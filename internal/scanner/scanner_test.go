package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"claude-environment-check/internal/model"
	"claude-environment-check/internal/probe"
	"github.com/gorilla/websocket"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSlowEgressDoesNotBlockOtherChecks(t *testing.T) {
	release := make(chan struct{})
	endpointStarted, wsStarted := make(chan struct{}), make(chan struct{})
	done := make(chan routeResult, 1)
	go func() {
		done <- runRouteJobs(context.Background(), time.Second, false, routeJobs{
			route: func(context.Context) (model.Route, string) { <-release; return model.Route{Name: "direct"}, "" },
			endpoint: func(context.Context) (model.Check, model.Check) {
				close(endpointStarted)
				return model.Check{Status: model.Pass}, model.Check{Status: model.Pass}
			},
			websocket: func(context.Context, string) model.Check { close(wsStarted); return model.Check{Status: model.Pass} },
		})
	}()
	for _, started := range []<-chan struct{}{endpointStarted, wsStarted} {
		select {
		case <-started:
		case <-time.After(time.Second):
			close(release)
			t.Fatal("slow IP lookup blocked an independent check")
		}
	}
	close(release)
	select {
	case result := <-done:
		if result.endpoint.Status != model.Pass || result.wsCheck.Status != model.Pass {
			t.Fatal("independent result lost")
		}
	case <-time.After(time.Second):
		t.Fatal("scan did not finish")
	}
}

func TestProbeWebSocketWaitsForSameSession(t *testing.T) {
	got := make(chan string, 1)
	result := runRouteJobs(context.Background(), time.Second, true, routeJobs{
		route:    func(context.Context) (model.Route, string) { return model.Route{Name: "direct"}, "probe-token" },
		endpoint: func(context.Context) (model.Check, model.Check) { return model.Check{}, model.Check{} },
		websocket: func(_ context.Context, token string) model.Check {
			got <- token
			return model.Check{Status: model.Pass}
		},
	})
	if <-got != "probe-token" || result.wsCheck.Status != model.Pass {
		t.Fatal("probe WebSocket did not use matching session")
	}
}

func TestPublicIPReturnsFirstSuccessfulProvider(t *testing.T) {
	var calls atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ip":"8.8.8.8"}`)), Request: req}, nil
	})}
	obs := observePublicIP(context.Background(), client)
	if obs.IP != "8.8.8.8" || obs.Source != "api64.ipify.org" || calls.Load() != 1 {
		t.Fatalf("first successful provider was not used: %+v, calls %d", obs, calls.Load())
	}
}

func TestAnthropicAlreadyCanceledIsUnknownNotFailed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("cancelled request was issued")
		return nil, errors.New("unexpected")
	})}
	c, tls := inspectAnthropic(ctx, client, "direct")
	if c.Status != model.Unknown || c.Observed || tls.Status != model.Unknown || tls.Observed {
		t.Fatalf("cancelled check misclassified: %+v %+v", c, tls)
	}
}

func TestManualWindowsProxyPerSchemeAndBypass(t *testing.T) {
	cfg := systemProxyConfig{Enabled: true, Server: "http=127.0.0.1:18080;https=127.0.0.1:18081", Bypass: "<local>;*.example.org;exact.test:443"}
	proxy, err := manualSystemProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ target, want string }{
		{"http://public.example.com/", "http://127.0.0.1:18080"},
		{"https://public.example.com/", "http://127.0.0.1:18081"},
		{"wss://public.example.com/", "http://127.0.0.1:18081"},
		{"https://foo.example.org/", ""}, {"https://exact.test/", ""}, {"http://intranet/", ""},
	} {
		r, _ := http.NewRequest("GET", tc.target, nil)
		got, err := proxy(r)
		if err != nil {
			t.Fatal(err)
		}
		actual := ""
		if got != nil {
			actual = got.String()
		}
		if actual != tc.want {
			t.Errorf("%s: got %q want %q", tc.target, actual, tc.want)
		}
	}
	if _, err = manualSystemProxy(systemProxyConfig{Enabled: true, Server: "127.0.0.1:8888", PACConfigured: true}); err == nil {
		t.Fatal("PAC must not be treated as manual")
	}
}

func TestWindowsManualProxyActuallyRoutesHTTPRequest(t *testing.T) {
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "example.invalid" {
			t.Errorf("request did not reach proxy as absolute URL: %s", r.URL)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxyServer.Close()
	proxy, err := manualSystemProxy(systemProxyConfig{Enabled: true, Server: proxyServer.URL})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: proxy}, Timeout: 2 * time.Second}
	res, err := client.Get("http://example.invalid/hello")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("status %d", res.StatusCode)
	}
}

func TestSchemeLessSystemProxyCredentialsNeverEnterReport(t *testing.T) {
	cfg := systemProxyConfig{Enabled: true, Server: "http=alice:secret@proxy.example:8080;https=alice:secret@proxy.example:8080", Bypass: "internal.example", PACConfigured: false}
	proxy, err := manualSystemProxy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	spec := routeSpec{name: "windows-system", proxy: proxy}
	sanitized := proxyForTarget(spec, "https://api.anthropic.com/")
	route := model.Route{Name: "windows-system", Proxy: sanitized, EgressProxy: sanitized}
	serialized, err := json.Marshal(routeConsistency([]model.Route{route}))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{systemProxySummary(cfg), sanitized, string(serialized)} {
		if strings.Contains(value, "alice") || strings.Contains(value, "secret") {
			t.Fatal("proxy credentials leaked into report")
		}
	}
	if sanitized != "http://proxy.example:8080" {
		t.Fatalf("unexpected sanitized proxy %q", sanitized)
	}
}

func TestLiveWindowsSystemProxyReadOnly(t *testing.T) {
	if os.Getenv("CEC_TEST_LIVE_SYSTEM_PROXY") != "1" {
		t.Skip("explicit live validation not requested")
	}
	cfg, err := readSystemProxy()
	if err != nil {
		t.Fatalf("system proxy configuration unavailable: %v", err)
	}
	proxy, err := manualSystemProxy(cfg)
	if err != nil {
		t.Fatalf("manual proxy cannot be tested: %v", err)
	}
	spec := routeSpec{name: "windows-system", proxy: proxy}
	request, err := http.NewRequest(http.MethodGet, "https://api.anthropic.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := proxy(request)
	if err != nil {
		t.Fatal("proxy selection failed")
	}
	t.Logf("configured=%t pac=%t target_used_proxy=%t", cfg.Enabled, cfg.PACConfigured, selected != nil)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	request = request.WithContext(ctx)
	client := makeClient(spec, 8*time.Second)
	response, err := client.Do(request)
	if err != nil {
		t.Log("live HTTP request failed; no response status recorded")
		return
	}
	response.Body.Close()
	t.Logf("live HTTP response status=%d", response.StatusCode)
	ipCtx, ipCancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer ipCancel()
	ip := observePublicIP(ipCtx, client)
	if ip.IP == "" {
		t.Log("live public egress observation unavailable")
		return
	}
	t.Logf("egress_provider=%s egress_used_proxy=%t", ip.Source, proxyForTarget(spec, ip.Endpoint) != "direct")
	route := model.Route{PublicIP: ip.IP}
	applyPublicGeo(ipCtx, client, &route)
	t.Logf("geo_provider=%s has_country=%t has_asn=%t has_organization=%t", route.GeoSource, route.CountryCode != "", route.ASN != "", route.Organization != "")
}

func TestProbeFailureSurvivesSuccessfulPublicFallback(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		status := http.StatusOK
		body := `{"ip":"8.8.8.8"}`
		switch req.URL.Hostname() {
		case "bad-probe.invalid":
			status = http.StatusServiceUnavailable
			body = `{}`
		case "api64.ipify.org":
		case "ipwhois.app":
			body = `{"ip":"8.8.8.8","success":true,"country":"US","country_code":"US","asn":"AS15169","org":"Example"}`
		default:
			t.Fatalf("unexpected URL %s", req.URL.Hostname())
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	r, token := inspectRoute(context.Background(), client, routeSpec{name: "direct"}, model.ScanOptions{ProbeURL: "https://bad-probe.invalid", PublicFallback: true})
	if token != "" || r.Source != "api64.ipify.org" || r.PublicIP != "8.8.8.8" || r.GeoSource != "ipwhois.app" || !strings.Contains(r.Error, "Probe request failed") || !strings.Contains(r.Error, "public IP methods") {
		t.Fatalf("probe failure or successful fallback lost: %+v", r)
	}
}

func TestEnvironmentProxyHonorsNoProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example:8080")
	t.Setenv("HTTP_PROXY", "http://other.example:8080")
	t.Setenv("NO_PROXY", "api.anthropic.com")
	spec := routeSpecs("system-proxy")[0]
	for _, tc := range []struct{ destination, want string }{
		{"https://api.anthropic.com/v1/models", ""},
		{"https://example.com/", "http://proxy.example:8080"},
		{"http://example.com/", "http://other.example:8080"},
		{"wss://example.com/", "http://proxy.example:8080"},
	} {
		req, err := http.NewRequest(http.MethodGet, tc.destination, nil)
		if err != nil {
			t.Fatal(err)
		}
		p, err := spec.proxy(req)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if p != nil {
			got = p.String()
		}
		if got != tc.want {
			t.Errorf("proxy(%q) = %q, want %q", tc.destination, got, tc.want)
		}
	}
}

func TestEndpointResponseCategories(t *testing.T) {
	for code, want := range map[int]string{401: "authentication_required", 403: "forbidden", 429: "rate_or_quota_limit", 451: "legal_restriction", 503: "server_error", 529: "overloaded"} {
		if got := classifyEndpointStatus(code); got != want {
			t.Errorf("HTTP %d: %s", code, got)
		}
	}
}

func TestInvalidProbeURLDoesNotPanic(t *testing.T) {
	for _, input := range []string{"%", "example.com", "file:///tmp/probe"} {
		if _, err := probeObserve(context.Background(), http.DefaultClient, input); err == nil {
			t.Errorf("probeObserve(%q) unexpectedly succeeded", input)
		}
	}
}

func TestHTTPSProxyDiagnosticDoesNotSendPlaintext(t *testing.T) {
	u, _ := url.Parse("https://user:password@127.0.0.1:1")
	got := proxyDiagnostics(u)
	if got["connect_method"] != "https-proxy-not-probed" {
		t.Fatalf("unexpected result: %v", got)
	}
	if strings.Contains(strings.ToLower(strings.TrimSpace(got["connect_method"].(string))), "password") {
		t.Fatal("credential leaked")
	}
}

func TestSystemReadinessDoesNotTreatLocaleAsFailure(t *testing.T) {
	c := systemCheck(model.Platform{OS: "windows", Locale: "zh-CN", Timezone: "Asia/Shanghai", ClaudePath: "claude"})
	if c.Status != model.Pass {
		t.Fatalf("status = %s", c.Status)
	}
}

func TestEgressTypeDoesNotClaimAccountRisk(t *testing.T) {
	for _, routes := range [][]model.Route{
		nil,
		{{Name: "direct", PublicIP: "203.0.113.1", CountryCode: "US", Organization: "Unknown provider"}},
		{{Name: "direct", PublicIP: "203.0.113.1", CountryCode: "US", Organization: "Cloud hosting"}},
	} {
		c := egressIPTypeCheck(routes)
		if c.Status != model.Unknown {
			t.Fatalf("status = %s for %v", c.Status, routes)
		}
	}
}

func TestNetworkConfigHidesValues(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "socks5://private-user:private-pass@proxy.example:1234")
	c := networkConfigCheck()
	if c.Status != model.Warn {
		t.Fatalf("status = %s", c.Status)
	}
	for _, v := range c.Evidence {
		if strings.Contains(strings.ToLower(strings.TrimSpace(toString(v))), "private") {
			t.Fatal("private value leaked")
		}
	}
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func TestProbePrivateAddressIsNotReportedAsPublicEgress(t *testing.T) {
	for _, tc := range []struct {
		address    string
		wantPublic bool
	}{
		{"127.0.0.1", false},
		{"192.168.1.20", false},
		{"100.64.0.10", false},
		{"203.0.113.5", false},
		{"::1", false},
		{"fe80::1", false},
		{"2001:db8::1", false},
		{"8.8.8.8", true},
		{"2606:4700:4700::1111", true},
	} {
		t.Run(tc.address, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/session":
					_, _ = w.Write([]byte(`{"token":"example-token"}`))
				case "/v1/observe":
					_, _ = w.Write([]byte(`{"ip":"` + tc.address + `"}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			route, _ := inspectRoute(context.Background(), server.Client(), routeSpec{name: "direct"}, model.ScanOptions{ProbeURL: server.URL, PublicFallback: false})
			if tc.wantPublic && route.PublicIP != tc.address {
				t.Fatalf("public address was not preserved: %+v", route)
			}
			if !tc.wantPublic && (route.PublicIP != "" || !strings.Contains(route.Error, "non-public")) {
				t.Fatalf("private address reported as public: %+v", route)
			}
		})
	}
}

func TestPublicIPServicesRejectPrivateAndInvalidAnswers(t *testing.T) {
	for _, tc := range []struct {
		body   string
		json   bool
		wantOK bool
	}{
		{`{"ip":"127.0.0.1"}`, true, false},
		{`{"ip":"100.64.0.1"}`, true, false},
		{`{"ip":"8.8.8.8"}`, true, true},
		{"192.168.1.1\n", false, false},
		{"not-an-ip", false, false},
		{"8.8.4.4\n", false, true},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.body)) }))
		_, err := fetchPublicIP(context.Background(), server.Client(), server.URL, tc.json)
		server.Close()
		if (err == nil) != tc.wantOK {
			t.Errorf("body %q: got error %v, want success=%v", tc.body, err, tc.wantOK)
		}
	}
}

func TestHTTPAndWebSocketUseTheSameProbeSession(t *testing.T) {
	probeServer, err := probe.New(probe.Config{Secret: []byte("01234567890123456789012345678901")})
	if err != nil {
		t.Fatal(err)
	}
	defer probeServer.Close()
	seenAuth := make(chan string, 1)
	handler := probeServer.Handler()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/ws" {
			seenAuth <- r.Header.Get("Authorization")
		}
		handler.ServeHTTP(w, r)
	}))
	defer server.Close()
	spec := routeSpec{name: "direct"}
	route, token := inspectRoute(context.Background(), server.Client(), spec, model.ScanOptions{ProbeURL: server.URL})
	if token == "" || route.PublicIP != "" {
		t.Fatalf("unexpected HTTP probe result: %+v", route)
	}
	result := inspectWebSocket(context.Background(), spec, 3*time.Second, server.URL, token)
	if result.Status != model.Pass || result.Source != "self-hosted probe" || result.Evidence["ip_scope"] != "non-public or invalid" {
		t.Fatalf("unexpected WebSocket result: %+v", result)
	}
	if _, ok := result.Evidence["observed_ip"]; ok {
		t.Fatal("loopback address must not be reported as public egress")
	}
	if auth := <-seenAuth; auth != "Bearer "+token {
		t.Fatal("WebSocket did not use the HTTP session token")
	}
}

func TestProbeWebSocketReadHonorsContextCancellation(t *testing.T) {
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			defer conn.Close()
			_, _, _ = conn.ReadMessage()
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := observeProbeWebSocket(ctx, &websocket.Dialer{}, 5*time.Second, server.URL, "token")
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("read did not respond promptly to cancellation: error=%v duration=%v", err, time.Since(start))
	}
}

func TestProbeHTTPAndWebSocketEgressComparison(t *testing.T) {
	for _, tc := range []struct {
		wsIP string
		want model.Status
	}{
		{"8.8.8.8", model.Pass},
		{"8.8.4.4", model.Warn},
		{"", model.Pass},
	} {
		result := routeConsistency([]model.Route{{Name: "direct", Source: "self-hosted-probe", PublicIP: "8.8.8.8", WebSocketIP: tc.wsIP}})
		if result.Status != tc.want {
			t.Errorf("websocket IP %q: got %s want %s", tc.wsIP, result.Status, tc.want)
		}
	}
}
