package scanner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"claude-environment-check/internal/model"
	"claude-environment-check/internal/redact"
	"claude-environment-check/internal/scoring"
	"github.com/gorilla/websocket"
	"golang.org/x/net/http/httpproxy"
)

type Scanner struct{ now func() time.Time }

type routeResult struct {
	route    model.Route
	endpoint model.Check
	tlsCheck model.Check
	wsCheck  model.Check
}

type routeJobs struct {
	route     func(context.Context) (model.Route, string)
	endpoint  func(context.Context) (model.Check, model.Check)
	websocket func(context.Context, string) model.Check
}

func runRouteJobs(ctx context.Context, timeout time.Duration, needsProbe bool, jobs routeJobs) routeResult {
	type observedRoute struct {
		route model.Route
		token string
	}
	type endpointResult struct{ endpoint, tlsCheck model.Check }
	routeCh := make(chan observedRoute, 1)
	endpointCh := make(chan endpointResult, 1)
	wsCh := make(chan model.Check, 1)
	go func() {
		c, cancel := context.WithTimeout(ctx, 2*timeout)
		defer cancel()
		r, token := jobs.route(c)
		routeCh <- observedRoute{r, token}
	}()
	go func() {
		c, cancel := context.WithTimeout(ctx, 2*timeout)
		defer cancel()
		endpoint, tlsCheck := jobs.endpoint(c)
		endpointCh <- endpointResult{endpoint, tlsCheck}
	}()
	startWS := func(token string) {
		go func() {
			c, cancel := context.WithTimeout(ctx, 2*timeout)
			defer cancel()
			wsCh <- jobs.websocket(c, token)
		}()
	}
	if !needsProbe {
		startWS("")
	}
	observed := <-routeCh
	if needsProbe {
		startWS(observed.token)
	}
	endpoint := <-endpointCh
	wsCheck := <-wsCh
	if v, ok := wsCheck.Evidence["observed_ip"].(string); ok {
		observed.route.WebSocketIP = v
	}
	observed.route.WebSocket = wsCheck.Status
	return routeResult{observed.route, endpoint.endpoint, endpoint.tlsCheck, wsCheck}
}

type localeProfile struct {
	Culture       string   `json:"culture"`
	UICulture     string   `json:"ui_culture"`
	SystemLocale  string   `json:"system_locale"`
	UserLanguages []string `json:"user_languages"`
	Decimal       string   `json:"decimal"`
	List          string   `json:"list"`
	Date          string   `json:"date"`
	Time          string   `json:"time"`
	CodePage      string   `json:"code_page"`
}

func New() *Scanner { return &Scanner{now: time.Now} }

func (s *Scanner) Scan(ctx context.Context, opts model.ScanOptions) model.Report {
	started := s.now()
	if opts.TimeoutSeconds <= 0 {
		opts.TimeoutSeconds = 8
	}
	if opts.Profile == "" {
		opts.Profile = "all"
	}
	// Each network check receives its own budget: a slow egress service must not
	// consume the time reserved for the Anthropic, WebSocket or DNS checks.
	timeout := time.Duration(opts.TimeoutSeconds) * time.Second
	r := model.Report{
		SchemaVersion: model.SchemaVersion, ToolVersion: model.ToolVersion, RulesVersion: model.RulesVersion,
		GeneratedAt: started.UTC(), Platform: collectPlatform(),
		Routes: []model.Route{}, Checks: []model.Check{}, Evidence: []model.Evidence{}, Recommendations: []string{},
		PrivacyRedactions: []string{"proxy credentials", "Authorization", "x-api-key", "API keys and tokens"},
		Metadata:          map[string]any{"unofficial": true, "disclaimer": "Heuristic diagnostics; not Anthropic's private detection logic."},
	}

	routes := routeSpecs(opts.Profile)
	results := make(chan routeResult, len(routes))
	dnsResult := make(chan model.Check, 1)
	authResult := make(chan model.Check, 1)
	go func() { authResult <- claudeAuthStatus(ctx, r.Platform.ClaudePath) }()
	go func() {
		dnsCtx, cancel := context.WithTimeout(ctx, 2*timeout)
		defer cancel()
		dnsResult <- inspectDNS(dnsCtx, timeout, routes)
	}()
	var wg sync.WaitGroup
	for _, spec := range routes {
		wg.Add(1)
		go func(spec routeSpec) {
			defer wg.Done()
			client := makeClient(spec, timeout)
			defer client.CloseIdleConnections()
			results <- runRouteJobs(ctx, timeout, opts.ProbeURL != "", routeJobs{
				route:    func(c context.Context) (model.Route, string) { return inspectRoute(c, client, spec, opts) },
				endpoint: func(c context.Context) (model.Check, model.Check) { return inspectAnthropic(c, client, spec.name) },
				websocket: func(c context.Context, token string) model.Check {
					return inspectWebSocket(c, spec, timeout, opts.ProbeURL, token)
				},
			})
		}(spec)
	}
	wg.Wait()
	close(results)
	var endpointChecks, tlsChecks, wsChecks []model.Check
	for rr := range results {
		r.Routes = append(r.Routes, rr.route)
		endpointChecks = append(endpointChecks, rr.endpoint)
		tlsChecks = append(tlsChecks, rr.tlsCheck)
		wsChecks = append(wsChecks, rr.wsCheck)
	}
	sort.Slice(r.Routes, func(i, j int) bool { return r.Routes[i].Name < r.Routes[j].Name })
	r.Checks = append(r.Checks, systemCheck(r.Platform))
	r.Checks = append(r.Checks, networkConfigCheck())
	r.Checks = append(r.Checks, enterpriseCertificateCheck(started))
	r.Checks = append(r.Checks, systemProxyCheck())
	r.Checks = append(r.Checks, <-authResult)
	r.Checks = append(r.Checks, egressIPTypeCheck(r.Routes))
	r.Checks = append(r.Checks, collapse("anthropic.access", "network", "Anthropic API accessibility", 25, endpointChecks))
	r.Checks = append(r.Checks, collapse("tls.integrity", "tls", "TLS negotiation and certificate", 15, tlsChecks))
	r.Checks = append(r.Checks, routeConsistency(r.Routes))
	r.Checks = append(r.Checks, <-dnsResult)
	r.Checks = append(r.Checks, collapse("websocket.access", "websocket", "WebSocket connectivity", 10, wsChecks))
	if opts.Authenticated {
		r.Checks = append(r.Checks, authenticatedCheck(ctx, opts, time.Duration(opts.TimeoutSeconds)*time.Second))
	}
	if opts.RunDoctor {
		r.Checks = append(r.Checks, doctorCheck(ctx))
	}
	scoring.Apply(&r)
	r.DurationMS = time.Since(started).Milliseconds()
	return r
}

type routeSpec struct {
	name     string
	proxyURL *url.URL
	proxy    func(*http.Request) (*url.URL, error)
}

func routeSpecs(profile string) []routeSpec {
	direct := routeSpec{name: "direct"}
	if profile == "direct" {
		return []routeSpec{direct}
	}
	// Snapshot environment settings once per scan; select a route for each URL
	// so HTTPS_PROXY, HTTP_PROXY and NO_PROXY apply to the actual destination.
	proxyForURL := httpproxy.FromEnvironment().ProxyFunc()
	proxy := func(req *http.Request) (*url.URL, error) {
		u := *req.URL
		if u.Scheme == "wss" {
			u.Scheme = "https"
		}
		if u.Scheme == "ws" {
			u.Scheme = "http"
		}
		return proxyForURL(&u)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://api.anthropic.com/", nil)
	p, _ := proxy(req)
	env := routeSpec{name: "environment", proxyURL: p, proxy: proxy}
	if profile == "system-proxy" {
		return []routeSpec{env}
	}
	routes := []routeSpec{direct, env}
	if cfg, err := readSystemProxy(); err == nil {
		proxy := systemProxyResolver(cfg)
		routes = append(routes, routeSpec{name: "windows-system", proxy: proxy})
	}
	return routes
}

func makeClient(spec routeSpec, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy: nil, DialContext: (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: timeout, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true,
	}
	if spec.proxy != nil {
		tr.Proxy = observeProxy(spec.proxy)
		tr.OnProxyConnectResponse = recordProxyConnect
	}
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func proxyForTarget(spec routeSpec, target string) string {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return "unknown"
	}
	if spec.proxy == nil {
		return "direct"
	}
	p, err := spec.proxy(req)
	if err != nil {
		return "unknown"
	}
	if p == nil {
		return "direct"
	}
	return redact.Proxy(p.String())
}

func proxyForClient(client *http.Client, req *http.Request) string {
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.Proxy == nil {
		return "direct"
	}
	p, err := transport.Proxy(req)
	if err != nil {
		return "unknown"
	}
	if p == nil {
		return "direct"
	}
	return redact.Proxy(p.String())
}

func inspectRoute(ctx context.Context, client *http.Client, spec routeSpec, opts model.ScanOptions) (model.Route, string) {
	start := time.Now()
	r := model.Route{Name: spec.name, WebSocket: model.Unknown}
	probeToken := ""
	if spec.name == "windows-system" {
		r.Proxy = proxyForTarget(spec, "https://api.anthropic.com/")
	}
	if spec.proxyURL != nil {
		r.Proxy = redact.Proxy(spec.proxyURL.String())
		r.ProxyDiagnostics = proxyDiagnostics(spec.proxyURL)
	}
	if opts.ProbeURL != "" {
		if obs, err := probeObserve(ctx, client, opts.ProbeURL); err == nil {
			probeToken = obs.Token
			r.Source = "self-hosted-probe"
			r.EgressProxy = proxyForTarget(spec, opts.ProbeURL)
			r.TLS = obs.TLS
			if isPublicObservation(obs.IP) {
				r.PublicIP = obs.IP
				r.Country = obs.Country
				r.CountryCode = obs.CountryCode
				r.ASN = obs.ASN
				r.Organization = obs.Organization
				if obs.CountryCode != "" || obs.ASN != "" || obs.Organization != "" {
					r.GeoSource = "self-hosted-probe"
				}
			} else {
				// A probe on localhost or a private network can test its own
				// connection but cannot observe the public egress address.
				r.Error = "Probe observed a non-public or invalid address; public egress is unknown"
			}
		} else {
			r.Error = "Probe request failed: " + redact.Text(err.Error())
		}
	}
	if r.PublicIP == "" && opts.PublicFallback {
		if obs := observePublicIP(ctx, client); obs.IP != "" {
			r.PublicIP = obs.IP
			r.Source = obs.Source
			r.EgressProxy = proxyForTarget(spec, obs.Endpoint)
			if len(obs.Attempts) > 0 {
				fallbackDetails := "public IP methods: " + strings.Join(obs.Attempts, "; ")
				if r.Error != "" {
					r.Error += "; " + fallbackDetails
				} else {
					r.Error = fallbackDetails
				}
			}
			applyPublicGeo(ctx, client, &r)
		} else if len(obs.Attempts) > 0 {
			fallbackError := "Public egress observation unavailable: " + redact.Text(strings.Join(obs.Attempts, "; "))
			if r.Error != "" {
				r.Error += "; " + fallbackError
			} else {
				r.Error = fallbackError
			}
		}
	}
	if r.PublicIP == "" {
		if r.Error == "" {
			r.Error = "Public egress observation unavailable"
		}
	}
	r.LatencyMS = time.Since(start).Milliseconds()
	return r, probeToken
}

func isPublicObservation(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	// IsGlobalUnicast alone includes shared-address and documentation ranges.
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
}

type publicIPObservation struct {
	IP       string
	Source   string
	Endpoint string
	Attempts []string
}

func observePublicIP(ctx context.Context, client *http.Client) publicIPObservation {
	services := []struct {
		name string
		url  string
		json bool
	}{
		{"api64.ipify.org", "https://api64.ipify.org?format=json", true},
		{"checkip.amazonaws.com", "https://checkip.amazonaws.com", false},
		{"icanhazip.com", "https://icanhazip.com", false},
		{"ifconfig.me", "https://ifconfig.me/ip", false},
	}
	obs := publicIPObservation{}
	for _, svc := range services {
		if ctx.Err() != nil {
			obs.Attempts = append(obs.Attempts, "Remaining IP services not attempted: scan deadline or cancellation")
			break
		}
		ip, err := fetchPublicIP(ctx, client, svc.url, svc.json)
		if err != nil {
			obs.Attempts = append(obs.Attempts, svc.name+" failed: "+redact.Text(err.Error()))
			continue
		}
		obs.Attempts = append(obs.Attempts, svc.name+" observed "+ip)
		obs.IP = ip
		obs.Source = svc.name
		obs.Endpoint = svc.url
		return obs
	}
	return obs
}

func fetchPublicIP(ctx context.Context, client *http.Client, endpoint string, isJSON bool) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	req.Header.Set("User-Agent", "claude-environment-check/"+model.ToolVersion)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if isJSON {
		var v struct {
			IP string `json:"ip"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&v); err != nil {
			return "", err
		}
		if !isPublicObservation(strings.TrimSpace(v.IP)) {
			return "", errors.New("non-public or invalid IP in response")
		}
		return strings.TrimSpace(v.IP), nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(string(body))
	if !isPublicObservation(ip) {
		return "", errors.New("non-public or invalid IP in response")
	}
	return ip, nil
}

type probeObservation struct {
	IP, Country, CountryCode, ASN, Organization, Token string
	TLS                                                model.TLSInfo
}

func probeObserve(ctx context.Context, client *http.Client, base string) (probeObservation, error) {
	base = strings.TrimRight(base, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session", bytes.NewReader([]byte(`{}`)))
	if err != nil || req.URL.Host == "" || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
		return probeObservation{}, errors.New("invalid probe URL: expected an absolute HTTP(S) URL")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return probeObservation{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return probeObservation{}, fmt.Errorf("probe session: HTTP %d", resp.StatusCode)
	}
	var session struct {
		Token string `json:"token"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&session) != nil || session.Token == "" {
		return probeObservation{}, errors.New("invalid probe session")
	}
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/observe?session="+url.QueryEscape(session.Token), nil)
	resp, err = client.Do(req)
	if err != nil {
		return probeObservation{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return probeObservation{}, fmt.Errorf("probe observe: HTTP %d", resp.StatusCode)
	}
	var out struct {
		IP, Country, CountryCode, ASN, Organization string
		TLS                                         model.TLSInfo `json:"tls"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&out); err != nil {
		return probeObservation{}, err
	}
	return probeObservation{IP: out.IP, Country: out.Country, CountryCode: out.CountryCode, ASN: out.ASN, Organization: out.Organization, Token: session.Token, TLS: out.TLS}, nil
}

func applyPublicGeo(ctx context.Context, client *http.Client, r *model.Route) {
	providers := []struct{ name, endpoint string }{
		{"ipwhois.app", "https://ipwhois.app/json/"},
		{"ipwho.is", "https://ipwho.is/"},
	}
	var failed []string
	for _, provider := range providers {
		if ctx.Err() != nil {
			failed = append(failed, "remaining providers not attempted: timeout or cancellation")
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, provider.endpoint+url.PathEscape(r.PublicIP), nil)
		if err != nil {
			failed = append(failed, provider.name+": invalid request")
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			failed = append(failed, provider.name+": request failed")
			continue
		}
		var v struct {
			IP          string          `json:"ip"`
			Success     *bool           `json:"success"`
			Country     string          `json:"country"`
			CountryCode string          `json:"country_code"`
			ASN         json.RawMessage `json:"asn"`
			Org         string          `json:"org"`
			ISP         string          `json:"isp"`
			Connection  struct {
				ASN      json.RawMessage `json:"asn"`
				Org, ISP string
			} `json:"connection"`
		}
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 131072)).Decode(&v)
		resp.Body.Close()
		if resp.StatusCode/100 != 2 || decodeErr != nil || (v.Success != nil && !*v.Success) || (v.IP != "" && v.IP != r.PublicIP) {
			failed = append(failed, provider.name+": invalid or rejected response")
			continue
		}
		asn := v.ASN
		if len(asn) == 0 || string(asn) == "null" {
			asn = v.Connection.ASN
		}
		asnText := strings.Trim(string(asn), `"`)
		if asnText == "0" || asnText == "null" {
			asnText = ""
		}
		organization := firstNonEmpty(v.Org, v.ISP, v.Connection.Org, v.Connection.ISP)
		if v.CountryCode == "" && organization == "" && asnText == "" {
			failed = append(failed, provider.name+": no geographic or ASN data")
			continue
		}
		r.Country, r.CountryCode, r.ASN, r.Organization = v.Country, v.CountryCode, asnText, organization
		r.GeoSource = provider.name
		r.GeoError = strings.Join(failed, "; ")
		return
	}
	r.GeoError = strings.Join(failed, "; ")
}

func inspectAnthropic(ctx context.Context, client *http.Client, route string) (model.Check, model.Check) {
	start := time.Now()
	c := model.Check{ID: "anthropic.access." + route, Category: "network", Title: "Anthropic API via " + route, Weight: 25, Observed: false, Source: "api.anthropic.com"}
	type endpoint struct {
		name   string
		method string
		url    string
	}
	endpoints := []endpoint{
		{"root", http.MethodGet, "https://api.anthropic.com/"},
		{"models-no-key", http.MethodGet, "https://api.anthropic.com/v1/models"},
	}
	attempts := map[string]any{}
	var tlsState *tls.ConnectionState
	tlsAttempts := map[string]any{}
	tlsFailures := 0
	pass, warn, fail, unknown := 0, 0, 0, 0
	var summaries []string
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			unknown++
			attempts[ep.name] = map[string]any{"target": ep.url, "not_attempted": true, "reason": "deadline or cancellation"}
			continue
		}
		req, _ := http.NewRequestWithContext(ctx, ep.method, ep.url, nil)
		c.Observed = true
		req.Header.Set("User-Agent", "claude-environment-check/"+model.ToolVersion)
		if strings.Contains(ep.url, "/v1/") {
			req.Header.Set("anthropic-version", "2023-06-01")
		}
		resp, item, err := traceRequest(client, req)
		attempts[ep.name] = item
		if err != nil {
			var netErr net.Error
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
				unknown++
			} else {
				fail++
			}
			msg := fmt.Sprint(item["error"])
			if item["failure_stage"] == "tls" {
				tlsFailures++
				tlsAttempts[ep.name] = item
			}
			summaries = append(summaries, ep.name+": "+msg)
			continue
		}
		if resp.TLS != nil && tlsState == nil {
			copyState := *resp.TLS
			tlsState = &copyState
		}
		describeAPIResponse(resp, item)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		tlsAttempts[ep.name] = item
		summaries = append(summaries, apiStatusSummary(ep.name, item))
		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300, ep.name == "root" && resp.StatusCode == 404, ep.name == "models-no-key" && resp.StatusCode == 401:
			pass++
		case resp.StatusCode >= 500:
			fail++
		default:
			warn++
		}
	}
	c.Evidence = map[string]any{"route": route, "attempts": attempts}
	c.DurationMS = time.Since(start).Milliseconds()
	switch {
	case pass > 0 && fail == 0 && warn == 0 && unknown == 0:
		c.Status = model.Pass
	case pass > 0 || warn > 0:
		c.Status = model.Warn
	case fail > 0:
		c.Status = model.Fail
	default:
		c.Status = model.Unknown
	}
	c.Summary = strings.Join(summaries, " / ")
	if c.Summary == "" {
		c.Summary = "未执行，扫描已取消或超时"
	}
	tc := model.Check{ID: "tls.integrity." + route, Category: "tls", Title: "TLS via " + route, Weight: 15, Observed: tlsState != nil || tlsFailures > 0, Source: "api.anthropic.com", Evidence: map[string]any{"attempts": tlsAttempts}}
	switch {
	case tlsState == nil && tlsFailures > 0:
		tc.Status = model.Fail
		tc.Summary = "TLS 握手或证书校验失败"
	case tlsState == nil:
		tc.Status = model.Unknown
		tc.Summary = "未取得目标 TLS 握手结果"
	default:
		info := tlsInfo(tlsState)
		tc.Status = model.Pass
		if tlsFailures > 0 || len(tlsState.VerifiedChains) == 0 || len(tlsAttempts) != len(endpoints) {
			tc.Status = model.Warn
		}
		tc.Summary = info.Version + " / " + info.Cipher
		tc.Evidence["tls"] = info
	}
	return c, tc
}

// This is a connectivity observation, not an inference about account standing.
func tlsInfo(cs *tls.ConnectionState) model.TLSInfo {
	info := model.TLSInfo{Version: tlsVersion(cs.Version), Cipher: tls.CipherSuiteName(cs.CipherSuite), ALPN: cs.NegotiatedProtocol}
	if len(cs.PeerCertificates) > 0 {
		cert := cs.PeerCertificates[0]
		info.Issuer = cert.Issuer.String()
		info.Subject = cert.Subject.String()
		info.DNSNames = cert.DNSNames
		h := sha256.Sum256(cert.Raw)
		info.Fingerprint = hex.EncodeToString(h[:])
	}
	return info
}

func inspectWebSocket(ctx context.Context, spec routeSpec, timeout time.Duration, probeURL, probeToken string) model.Check {
	start := time.Now()
	d := websocket.Dialer{HandshakeTimeout: timeout, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if spec.proxy != nil {
		d.Proxy = spec.proxy
	}
	probeError := ""
	attempts := map[string]any{}
	if probeURL != "" && probeToken != "" {
		wsURL, _ := probeWSEndpoint(probeURL)
		began := time.Now()
		ip, err := observeProbeWebSocket(ctx, &d, timeout, probeURL, probeToken)
		item := map[string]any{"target": redact.Proxy(wsURL), "proxy": proxyForTarget(spec, wsURL), "duration_ms": time.Since(began).Milliseconds()}
		attempts["self-hosted-probe"] = item
		if err == nil {
			item["ok"] = true
			item["status"] = http.StatusSwitchingProtocols
			c := model.Check{ID: "websocket.access." + spec.name, Category: "websocket", Title: "WebSocket via " + spec.name, Weight: 10, Observed: true, Source: "self-hosted probe", DurationMS: time.Since(start).Milliseconds(), Status: model.Pass, Evidence: map[string]any{"probe_observed": true, "proxy": item["proxy"], "attempts": attempts}}
			if isPublicObservation(ip) {
				c.Evidence["observed_ip"] = ip
				c.Summary = "Probe WebSocket handshake succeeded and observed an exit address; this does not prove Claude uses the same route"
			} else {
				c.Evidence["ip_scope"] = "non-public or invalid"
				c.Summary = "Probe WebSocket handshake succeeded; public egress cannot be inferred from its observed address"
			}
			return c
		}
		probeError = transportError(err)
		item["error"] = probeError
	} else if probeURL != "" {
		attempts["self-hosted-probe"] = map[string]any{"not_attempted": true, "reason": "缺少 Probe 会话"}
		probeError = "Probe session unavailable; WebSocket exit could not be observed via the probe"
	}
	endpoints := []string{
		"wss://ws.postman-echo.com/raw",
		"wss://echo.websocket.events/",
	}
	success := 0
	for _, endpoint := range endpoints {
		if ctx.Err() != nil {
			attempts[endpoint] = map[string]any{"target": endpoint, "not_attempted": true}
			continue
		}
		began := time.Now()
		conn, resp, err := d.DialContext(ctx, endpoint, nil)
		item := map[string]any{"target": endpoint, "duration_ms": time.Since(began).Milliseconds()}
		item["proxy"] = proxyForTarget(spec, endpoint)
		if resp != nil {
			item["status"] = resp.StatusCode
		}
		if err != nil {
			item["error"] = transportError(err)
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			attempts[endpoint] = item
			continue
		}
		_ = conn.Close()
		item["ok"] = true
		attempts[endpoint] = item
		success++
	}
	c := model.Check{ID: "websocket.access." + spec.name, Category: "websocket", Title: "WebSocket via " + spec.name, Weight: 10, Observed: true, Source: "ws.postman-echo.com + echo.websocket.events", DurationMS: time.Since(start).Milliseconds(), Evidence: map[string]any{"attempts": attempts}}
	if probeError != "" {
		c.Evidence["probe_error"] = probeError
	}
	if success > 0 {
		c.Status = model.Pass
		if success < len(endpoints) || probeError != "" {
			c.Status = model.Warn
		}
		c.Summary = fmt.Sprintf("Public echo WebSocket handshake succeeded on %d/%d method(s); Probe WebSocket egress was not observed", success, len(endpoints))
		return c
	}
	c.Status = model.Fail
	if ctx.Err() != nil {
		c.Status = model.Unknown
	}
	c.Summary = "WebSocket 握手未成功；逐目标结果见详情"
	return c
}

func probeWSEndpoint(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("invalid probe URL")
	}
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/ws"
	u.RawPath, u.RawQuery, u.Fragment = "", "", ""
	u.User = nil
	return u.String(), nil
}
func observeProbeWebSocket(ctx context.Context, dialer *websocket.Dialer, timeout time.Duration, base, token string) (string, error) {
	wsURL, err := probeWSEndpoint(base)
	if err != nil {
		return "", err
	}
	// The session token is passed in a header, never embedded in a logged URL.
	header := http.Header{"Authorization": []string{"Bearer " + token}}
	conn, resp, err := dialer.DialContext(ctx, wsURL, header)
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		return "", err
	}
	defer conn.Close()
	conn.SetReadLimit(65536)
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	var result struct {
		IP string `json:"ip"`
	}
	if err := conn.ReadJSON(&result); err != nil {
		return "", err
	}
	return result.IP, nil
}

func routeConsistency(routes []model.Route) model.Check {
	c := model.Check{ID: "route.consistency", Category: "proxy", Title: "Route and proxy consistency", Weight: 20, Observed: true, Evidence: map[string]any{}}
	probeMismatch := false
	observedIPs := map[string]bool{}
	observedCount := 0
	if len(routes) == 0 {
		c.Status = model.Unknown
		c.Summary = "No route observations"
		return c
	}
	for _, r := range routes {
		ev := map[string]any{"ip": r.PublicIP, "country": r.CountryCode, "proxy_for_anthropic": r.Proxy, "egress_proxy": r.EgressProxy, "source": r.Source, "geo_source": r.GeoSource, "geo_error": r.GeoError}
		if r.PublicIP != "" {
			observedIPs[r.PublicIP] = true
			observedCount++
		}
		if r.Source == "self-hosted-probe" && r.PublicIP != "" && r.WebSocketIP != "" {
			ev["websocket_ip"] = r.WebSocketIP
			ev["probe_http_websocket_match"] = r.PublicIP == r.WebSocketIP
			probeMismatch = probeMismatch || r.PublicIP != r.WebSocketIP
		}
		if r.Error != "" {
			ev["note"] = r.Error
		}
		if r.Proxy != "" {
			ev["proxy_checks"] = r.ProxyDiagnostics
		}
		c.Evidence[r.Name] = ev
	}
	if len(routes) == 1 {
		if routes[0].PublicIP != "" {
			c.Status = model.Pass
			c.Summary = "Selected route produced an observable egress"
		} else {
			c.Status = model.Warn
			c.Summary = "Selected route exists, but public egress could not be confirmed"
		}
		if probeMismatch {
			c.Status = model.Warn
			c.Summary = "Probe observed different HTTP and WebSocket exits; this does not establish Claude's route"
		}
		return c
	}
	if observedCount < len(routes) {
		if observedCount > 0 {
			c.Status = model.Warn
			c.Summary = "Only part of the route egresses could be observed"
		} else {
			c.Status = model.Unknown
			c.Summary = "No route egress could be observed"
		}
	} else {
		c.Status = model.Pass
		c.Summary = "All configured test routes produced an egress observation; different targets may use different paths"
		if len(observedIPs) > 1 {
			c.Status = model.Warn
			c.Summary = "Test routes produced different egress IPs; destinations and providers may differ, so this does not establish Claude's route"
		}
	}
	if probeMismatch {
		c.Status = model.Warn
		c.Summary = "Probe observed different HTTP and WebSocket exits; this does not establish Claude's route"
	}
	return c
}

func egressIPTypeCheck(routes []model.Route) model.Check {
	c := model.Check{ID: "egress.ip_type", Category: "proxy", Title: "Egress geographic and organization observation", Weight: 10, Observed: true, Status: model.Unknown, Evidence: map[string]any{"rule": "Organization-name keywords are weak indicators; they cannot establish IP type, account risk, or static assignment."}}
	r := effectiveRoute(routes)
	if r == nil || r.PublicIP == "" {
		c.Summary = "Public egress IP was not observed; IP type and account risk are unknown"
		c.Evidence["verdict"] = "unknown"
		c.Evidence["reason"] = "No observable public egress IP"
		c.Remediation = "Use only organization-approved network configurations and verify the public exit type with a trusted IP intelligence source."
		return c
	}
	verdict, reasons := classifyEgressIP(*r)
	c.Evidence["selected_route"] = r.Name
	c.Evidence["public_ip"] = r.PublicIP
	c.Evidence["country"] = r.CountryCode
	c.Evidence["asn"] = r.ASN
	c.Evidence["organization"] = r.Organization
	c.Evidence["source"] = r.Source
	c.Evidence["geo_source"] = r.GeoSource
	c.Evidence["geo_error"] = r.GeoError
	c.Evidence["verdict"] = verdict
	c.Evidence["reasons"] = reasons
	c.Evidence["static_ip_note"] = "A static assignment cannot be established from an organization name."
	if r.GeoSource != "" && (r.CountryCode != "" || r.Organization != "" || r.ASN != "") {
		c.Status = model.Pass
		c.Source = r.GeoSource
		c.Summary = fmt.Sprintf("Geographic/ASN metadata observed (%s; %s; %s); residential type, static assignment and account risk cannot be determined from this metadata", r.CountryCode, r.ASN, r.Organization)
	} else {
		c.Summary = "Public egress observed, but geographic/ASN metadata or provider is unavailable; IP type remains unknown"
	}
	return c
}

func effectiveRoute(routes []model.Route) *model.Route {
	for i := range routes {
		if routes[i].Name == "windows-system" && routes[i].PublicIP != "" {
			return &routes[i]
		}
	}
	for i := range routes {
		if routes[i].Name == "environment" && routes[i].PublicIP != "" {
			return &routes[i]
		}
	}
	for i := range routes {
		if routes[i].Name == "direct" && routes[i].PublicIP != "" {
			return &routes[i]
		}
	}
	if len(routes) > 0 {
		return &routes[0]
	}
	return nil
}

func classifyEgressIP(r model.Route) (string, []string) {
	text := strings.ToLower(strings.Join([]string{r.ASN, r.Organization, r.Source}, " "))
	var reasons []string
	if r.CountryCode == "" || strings.TrimSpace(r.Organization+r.ASN) == "" {
		return "unknown", []string{"ASN/organization data is missing"}
	}
	if containsAny(text, datacenterIPMarkers()) {
		return "hosting_indicator", []string{"Organization name contains a hosting or network-provider keyword; this does not prove IP type"}
	}
	if containsAny(text, residentialISPMarkers()) {
		reasons = append(reasons, "ASN/organization looks like a consumer ISP or telecom access network")
		if r.Proxy != "" {
			reasons = append(reasons, "traffic is routed through a configured proxy; static assignment is not independently proven")
		}
		return "consumer_isp_indicator", reasons
	}
	return "unknown", []string{"Organization name has no recognized keyword; IP type is unknown"}
}

func containsAny(s string, markers []string) bool {
	for _, marker := range markers {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

func datacenterIPMarkers() []string {
	return []string{
		"amazon", "aws", "google cloud", "microsoft", "azure", "cloudflare", "akamai", "fastly", "oracle", "digitalocean", "linode", "akamai connected cloud",
		"vultr", "choopa", "ovh", "hetzner", "leaseweb", "m247", "datacamp", "datacenter", "data center", "colo", "colocation", "hosting", "host", "server",
		"vpn", "proxy", "tor", "cdn", "alibaba", "aliyun", "tencent", "huawei cloud", "baidu cloud", "ucloud", "cloud", "rackspace", "contabo", "ionos",
	}
}

func residentialISPMarkers() []string {
	return []string{
		"comcast", "xfinity", "charter", "spectrum", "cox", "verizon", "fios", "at&t", "att internet", "frontier", "centurylink", "lumen",
		"t-mobile", "tmobile", "starlink", "hughes", "viasat", "bt ", "british telecom", "deutsche telekom", "telekom", "orange", "vodafone",
		"telefonica", "movistar", "proximus", "ziggo", "kpn", "telia", "telenor", "swisscom", "bell", "rogers", "telus", "shaw",
		"telstra", "optus", "spark", "ntt", "kddi", "softbank", "docomo", "sk broadband", "korea telecom", "kt ", "lg uplus", "singtel",
		"starhub", "chunghwa", "hinet", "pccw", "hkbn", "telecom", "communications", "broadband", "fiber", "fibre", "cable", "isp",
	}
}

func proxyDiagnostics(u *url.URL) map[string]any {
	out := map[string]any{"configured": u != nil}
	if u == nil {
		return out
	}
	host := proxyHost(u)
	out["scheme"] = strings.ToLower(u.Scheme)
	out["host"] = host
	// HTTPS proxies require TLS before CONNECT, including before credentials.
	// Do not send the HTTP diagnostic over a plain TCP socket.
	if strings.EqualFold(u.Scheme, "https") {
		out["connect_method"] = "https-proxy-not-probed"
		return out
	}
	conn, err := net.DialTimeout("tcp", host, 2500*time.Millisecond)
	if err != nil {
		out["tcp_reachable"] = false
		out["tcp_error"] = redact.Text(err.Error())
		return out
	}
	out["tcp_reachable"] = true
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		out["connect_method"] = "http-connect"
		_, _ = fmt.Fprintf(conn, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\nUser-Agent: claude-environment-check/%s\r\n", model.ToolVersion)
		if u.User != nil {
			user := u.User.Username()
			pass, _ := u.User.Password()
			token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
			_, _ = fmt.Fprintf(conn, "Proxy-Authorization: Basic %s\r\n", token)
			out["auth_supplied"] = true
		}
		_, _ = fmt.Fprint(conn, "\r\n")
		buf := make([]byte, 256)
		n, e := conn.Read(buf)
		if e != nil {
			out["connect_error"] = redact.Text(e.Error())
		} else {
			line := strings.SplitN(string(buf[:n]), "\r\n", 2)[0]
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasPrefix(fields[0], "HTTP/") {
				out["connect_response"] = fields[0] + " " + fields[1]
				out["connect_ok"] = fields[1] == "200"
			} else {
				out["connect_response"] = "unrecognized proxy response"
				out["connect_ok"] = false
			}
		}
	case "socks5", "socks5h":
		out["connect_method"] = "socks5"
		ok, note := socks5Connect(conn, u, "api.anthropic.com", 443)
		out["connect_ok"] = ok
		if note != "" {
			out["connect_response"] = note
		}
	default:
		out["connect_method"] = "unsupported-proxy-scheme"
	}
	return out
}

func proxyHost(u *url.URL) string {
	host := u.Host
	if !strings.Contains(host, ":") {
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
			host += ":8080"
		case "socks5", "socks5h":
			host += ":1080"
		}
	}
	return host
}

func socks5Connect(conn net.Conn, u *url.URL, target string, port int) (bool, string) {
	methods := []byte{0x00}
	if u.User != nil {
		methods = append(methods, 0x02)
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return false, redact.Text(err.Error())
	}
	buf := make([]byte, 260)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return false, redact.Text(err.Error())
	}
	if buf[0] != 0x05 {
		return false, "not a SOCKS5 proxy"
	}
	if buf[1] == 0xff {
		return false, "SOCKS5 server rejected available authentication methods"
	}
	if buf[1] == 0x02 {
		if u.User == nil {
			return false, "SOCKS5 server requested authentication without credentials"
		}
		user := u.User.Username()
		pass, _ := u.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			return false, "SOCKS5 username/password is too long"
		}
		pkt := []byte{0x01, byte(len(user))}
		pkt = append(pkt, []byte(user)...)
		pkt = append(pkt, byte(len(pass)))
		pkt = append(pkt, []byte(pass)...)
		if _, err := conn.Write(pkt); err != nil {
			return false, redact.Text(err.Error())
		}
		if _, err := io.ReadFull(conn, buf[:2]); err != nil {
			return false, redact.Text(err.Error())
		}
		if buf[1] != 0x00 {
			return false, "SOCKS5 authentication failed"
		}
	}
	if len(target) > 255 {
		return false, "target hostname too long"
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(target))}
	req = append(req, []byte(target)...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return false, redact.Text(err.Error())
	}
	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return false, redact.Text(err.Error())
	}
	if buf[1] != 0x00 {
		return false, fmt.Sprintf("SOCKS5 connect reply 0x%02x", buf[1])
	}
	var skip int
	switch buf[3] {
	case 0x01:
		skip = 4 + 2
	case 0x03:
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return false, redact.Text(err.Error())
		}
		skip = int(buf[0]) + 2
	case 0x04:
		skip = 16 + 2
	default:
		return false, "SOCKS5 returned unknown address type"
	}
	if _, err := io.ReadFull(conn, buf[:skip]); err != nil {
		return false, redact.Text(err.Error())
	}
	return true, "SOCKS5 CONNECT to api.anthropic.com:443 succeeded"
}

func systemCheck(p model.Platform) model.Check {
	c := model.Check{ID: "system.readiness", Category: "system", Title: "System and Claude Code availability", Weight: 15, Observed: true, Evidence: map[string]any{"os": p.OS, "arch": p.Architecture, "timezone": p.Timezone, "utc_offset": p.UTCOffset, "locale": p.Locale, "system_locale": p.SystemLocale, "user_languages": p.UserLanguages, "format_settings": p.FormatSettings, "code_page": p.CodePage, "claude_version": p.ClaudeVersion, "dns_servers": p.DNSServers, "proxy_env_names": mapKeys(p.ProxyEnv)}}
	if p.OS != "windows" && p.OS != "darwin" && p.OS != "linux" {
		c.Status = model.Fail
		c.Summary = "Unsupported operating system"
	} else if p.ClaudePath == "" {
		c.Status = model.Warn
		c.Summary = "Claude Code executable was not found; language, timezone and DNS do not establish actual location or account status"
		c.Remediation = "Install Claude Code using Anthropic's official instructions."
	} else {
		c.Status = model.Pass
		c.Summary = "Claude Code executable found; language, timezone and DNS do not establish actual location or account status"
	}
	return c
}

// Only record variable presence and proxy scheme; values can contain credentials,
// internal hostnames, certificate paths, or other sensitive information.
func networkConfigCheck() model.Check {
	c := model.Check{ID: "network.config", Category: "network", Title: "Claude Code network configuration", Weight: 0, Observed: true, Status: model.Pass, Source: "process environment", Evidence: map[string]any{}}
	for _, pair := range [][2]string{{"HTTPS_PROXY", "https_proxy"}, {"HTTP_PROXY", "http_proxy"}, {"NO_PROXY", "no_proxy"}, {"ALL_PROXY", "all_proxy"}, {"NODE_EXTRA_CA_CERTS", ""}, {"CLAUDE_CODE_CLIENT_CERT", ""}, {"CLAUDE_CODE_CLIENT_KEY", ""}} {
		value := firstEnv(pair[0], pair[1])
		c.Evidence[pair[0]+"_configured"] = value != ""
		if (pair[0] == "HTTPS_PROXY" || pair[0] == "HTTP_PROXY") && value != "" {
			u, err := url.Parse(value)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				c.Status = model.Warn
				c.Evidence[pair[0]+"_supported_scheme"] = false
			} else {
				c.Evidence[pair[0]+"_supported_scheme"] = true
			}
		}
	}
	rawBase := strings.TrimSpace(os.Getenv("ANTHROPIC_BASE_URL"))
	c.Evidence["scan_api_origin"] = "https://api.anthropic.com"
	if rawBase != "" {
		c.Evidence["configured_api_origin"] = configuredOrigin(rawBase)
	}
	c.Evidence["route_interpretation"] = "The environment route uses Go proxy rules in this process; Claude Code uses different variable precedence and NO_PROXY parsing, so its actual route can differ."
	c.Summary = "Proxy and certificate variables checked for presence only; this tool's Go route may differ from Claude Code and does not prove account eligibility"
	if c.Status == model.Warn {
		c.Summary = "A configured proxy URL is invalid or uses a scheme not supported by Claude Code; HTTP(S) proxy URLs are supported"
	}
	return c
}

func systemProxyCheck() model.Check {
	c := model.Check{ID: "system.proxy", Category: "proxy", Title: "Windows user proxy configuration", Source: "current user Internet Settings", Weight: 0, Status: model.Unknown, Evidence: map[string]any{}}
	cfg, err := readSystemProxy()
	if err != nil {
		c.Summary = "Windows user proxy settings are unavailable on this system"
		return c
	}
	c.Observed = true
	c.Evidence["enabled"] = cfg.Enabled
	c.Evidence["manual_server_configured"] = cfg.Server != ""
	c.Evidence["bypass_configured"] = cfg.Bypass != ""
	c.Evidence["pac_configured"] = cfg.PACConfigured
	c.Evidence["auto_detect"] = cfg.AutoDetect
	if cfg.PACConfigured || cfg.AutoDetect {
		c.Status = model.Pass
		c.Summary = "Windows 已配置自动代理。各目标的 WinHTTP 实际解析结果见 Windows 系统路径明细"
		return c
	}
	if _, err := manualSystemProxy(cfg); err != nil {
		c.Status = model.Warn
		c.Summary = "Windows 手动代理配置无法解析"
		return c
	}
	c.Status = model.Pass
	if cfg.Enabled {
		c.Summary = "已读取 Windows 手动代理；各目标的实际路径见扫描明细"
	} else {
		c.Summary = "Windows 用户代理未启用"
	}
	return c
}

// This invokes the official CLI's read-only status command. Never include raw
// output: it may contain account identifiers. It does not trigger login.
func claudeAuthStatus(parent context.Context, path string) model.Check {
	c := model.Check{ID: "claude.auth_status", Category: "system", Title: "Claude Code login status", Status: model.Unknown, Source: "claude auth status --json", Evidence: map[string]any{}}
	if path == "" {
		c.Summary = "Claude Code executable not found; login status unknown"
		return c
	}
	if runtime.GOOS == "windows" && (strings.HasSuffix(strings.ToLower(path), ".cmd") || strings.HasSuffix(strings.ToLower(path), ".bat")) {
		c.Summary = "Windows batch shim detected; safe read-only status invocation is unsupported for this installation"
		c.Evidence["installation_type"] = "windows_batch_shim"
		return c
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "auth", "status", "--json")
	hideCommand(cmd)
	out, err := cmd.Output()
	var status struct {
		LoggedIn    *bool  `json:"loggedIn"`
		AuthMethod  string `json:"authMethod"`
		APIProvider string `json:"apiProvider"`
	}
	if json.Unmarshal(out, &status) != nil || status.LoggedIn == nil {
		c.Summary = "CLI status unavailable, timed out, or unsupported; login status unknown"
		return c
	}
	_ = err // Some CLI versions use a non-zero exit code to report logged-out.
	c.Observed = true
	c.Evidence["logged_in"] = *status.LoggedIn
	for name, value := range map[string]string{"auth_method": status.AuthMethod, "api_provider": status.APIProvider} {
		if safeStatusLabel(value) {
			c.Evidence[name] = value
		}
	}
	if *status.LoggedIn {
		c.Status = model.Pass
		c.Summary = "CLI reports a local login; account permissions and remote requests were not verified"
	} else {
		c.Status = model.Warn
		c.Summary = "CLI reports no current login; no login was attempted"
	}
	return c
}

func safeStatusLabel(s string) bool {
	if len(s) == 0 || len(s) > 40 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func authenticatedCheck(ctx context.Context, opts model.ScanOptions, timeout time.Duration) model.Check {
	c := model.Check{ID: "anthropic.authenticated", Category: "network", Title: "Optional authenticated API check", Weight: 0, Observed: false, Source: "api.anthropic.com", Evidence: map[string]any{"route": "environment", "attempts": map[string]any{}}}
	key := opts.APIKey
	if key == "" {
		key = os.Getenv("ANTHROPIC_API_KEY")
	}
	if key == "" {
		c.Status = model.Unknown
		c.Summary = "No API key supplied"
		return c
	}
	c.Observed = true
	client := makeClient(routeSpecs("system-proxy")[0], timeout)
	defer client.CloseIdleConnections()
	attempts := c.Evidence["attempts"].(map[string]any)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.anthropic.com/v1/models", nil)
	req.Header.Set("x-api-key", key)
	req.Header.Set("anthropic-version", "2023-06-01")
	resp, item, err := traceRequest(client, req)
	attempts["models-authenticated"] = item
	if err != nil {
		c.Status = model.Fail
		c.Summary = transportError(err)
		return c
	}
	var models struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if resp.StatusCode/100 == 2 {
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&models)
		c.Status = model.Pass
		c.Summary = "API key accepted by the models endpoint"
	} else {
		c.Status = model.Fail
		describeAPIResponse(resp, item)
		c.Summary = apiStatusSummary("鉴权", item)
		if resp.StatusCode == 429 {
			c.Status = model.Warn
		}
	}
	_ = resp.Body.Close()
	if opts.ModelRequest && c.Status == model.Pass {
		if len(models.Data) == 0 {
			c.Status = model.Unknown
			c.Summary = "Authentication succeeded, but no model was available for the confirmed request"
		} else {
			payload, _ := json.Marshal(map[string]any{"model": models.Data[0].ID, "max_tokens": 1, "messages": []map[string]string{{"role": "user", "content": "Reply OK"}}})
			req, _ = http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewReader(payload))
			req.Header.Set("x-api-key", key)
			req.Header.Set("anthropic-version", "2023-06-01")
			req.Header.Set("content-type", "application/json")
			modelResp, result, e := traceRequest(client, req)
			attempts["messages-authenticated"] = result
			if e != nil {
				c.Status = model.Fail
				c.Summary = "Confirmed model request failed: " + redact.Text(e.Error())
			} else {
				status := modelResp.StatusCode
				describeAPIResponse(modelResp, result)
				_, _ = io.Copy(io.Discard, io.LimitReader(modelResp.Body, 4096))
				_ = modelResp.Body.Close()
				if status/100 == 2 {
					c.Status = model.Pass
					c.Summary = "Authentication and confirmed one-token model request succeeded"
				} else if status == 429 {
					c.Status = model.Warn
					c.Summary = apiStatusSummary("模型请求", result)
				} else {
					c.Status = model.Fail
					c.Summary = apiStatusSummary("模型请求", result)
				}
			}
		}
	}
	key = ""
	return c
}

func doctorCheck(ctx context.Context) model.Check {
	c := model.Check{ID: "claude.doctor", Category: "system", Title: "Claude doctor", Weight: 0, Observed: true}
	p, err := exec.LookPath("claude")
	if err != nil {
		c.Status = model.Unknown
		c.Summary = "Claude executable not found"
		return c
	}
	cmd := exec.CommandContext(ctx, p, "doctor")
	hideCommand(cmd)
	out, err := cmd.CombinedOutput()
	summary := redact.Text(string(out))
	if len(summary) > 1000 {
		summary = summary[:1000]
	}
	c.Evidence = map[string]any{"output": summary}
	if err != nil {
		c.Status = model.Warn
		c.Summary = "claude doctor returned an error"
	} else {
		c.Status = model.Pass
		c.Summary = "claude doctor completed"
	}
	return c
}

func collapse(id, category, title string, weight int, items []model.Check) model.Check {
	c := model.Check{ID: id, Category: category, Title: title, Weight: weight, Observed: false, Evidence: map[string]any{}}
	if len(items) == 0 {
		c.Status = model.Unknown
		c.Summary = "No checks were run"
		return c
	}
	pass, warn, fail, unknown := 0, 0, 0, 0
	for _, item := range items {
		c.Observed = c.Observed || item.Observed
		c.Evidence[item.ID] = map[string]any{"status": item.Status, "summary": item.Summary, "source": item.Source, "duration_ms": item.DurationMS, "observed": item.Observed, "evidence": item.Evidence}
		switch item.Status {
		case model.Pass:
			pass++
		case model.Warn:
			warn++
		case model.Fail:
			fail++
		default:
			unknown++
		}
	}
	switch {
	case pass > 0 && warn == 0 && fail == 0:
		if unknown > 0 {
			c.Status = model.Warn
		} else {
			c.Status = model.Pass
		}
	case pass > 0 || warn > 0:
		c.Status = model.Warn
	case fail > 0:
		c.Status = model.Fail
	default:
		c.Status = model.Unknown
	}
	c.Summary = fmt.Sprintf("%d route check(s): %d normal, %d need attention, %d failed, %d unknown", len(items), pass, warn, fail, unknown)
	return c
}

func collectPlatform() model.Platform {
	host, _ := os.Hostname()
	p := model.Platform{OS: runtime.GOOS, Architecture: runtime.GOARCH, Hostname: host, ProxyEnv: map[string]string{}}
	now := time.Now()
	p.Timezone = now.Location().String()
	_, off := now.Zone()
	p.UTCOffset = fmt.Sprintf("%+03d:%02d", off/3600, (off%3600)/60)
	p.Locale = firstEnv("LC_ALL", "LC_CTYPE", "LANG", "LANGUAGE")
	lp := systemLocaleProfile()
	if p.Locale == "" {
		p.Locale = firstNonEmpty(lp.Culture, lp.UICulture)
	}
	p.SystemLocale = firstNonEmpty(lp.SystemLocale, lp.UICulture, lp.Culture)
	p.UserLanguages = uniqueStrings(lp.UserLanguages)
	p.FormatSettings = compactMap(map[string]string{"decimal": lp.Decimal, "list": lp.List, "date": lp.Date, "time": lp.Time})
	p.CodePage = lp.CodePage
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"} {
		if v := firstEnv(k, strings.ToLower(k)); v != "" {
			if strings.Contains(k, "PROXY") && k != "NO_PROXY" {
				v = redact.Proxy(v)
			}
			p.ProxyEnv[k] = v
		}
	}
	p.DNSServers = systemDNSServers()
	p.SystemProxy = systemProxy()
	if path, err := exec.LookPath("claude"); err == nil {
		p.ClaudePath = path
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "--version")
		hideCommand(cmd)
		if out, e := cmd.CombinedOutput(); e == nil {
			p.ClaudeVersion = strings.TrimSpace(redact.Text(string(out)))
		}
	}
	return p
}

func systemLocaleProfile() localeProfile {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "windows":
		script := "$ErrorActionPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new(); $c=Get-Culture; $ui=Get-UICulture; $sys=Get-WinSystemLocale; $langs=@(); try{$langs=@((Get-WinUserLanguageList).LanguageTag)}catch{}; $cp=((cmd /c chcp) -join ' '); [pscustomobject]@{culture=$c.Name; ui_culture=$ui.Name; system_locale=$sys.Name; user_languages=$langs; decimal=$c.NumberFormat.NumberDecimalSeparator; list=$c.TextInfo.ListSeparator; date=$c.DateTimeFormat.ShortDatePattern; time=$c.DateTimeFormat.ShortTimePattern; code_page=$cp} | ConvertTo-Json -Compress"
		cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", script)
		hideCommand(cmd)
		out, err := cmd.Output()
		if err != nil {
			return localeProfile{}
		}
		var lp localeProfile
		if json.Unmarshal(out, &lp) == nil {
			lp.CodePage = strings.TrimSpace(redact.Text(lp.CodePage))
			return lp
		}
	case "darwin":
		cmd := exec.CommandContext(ctx, "defaults", "read", "-g", "AppleLanguages")
		hideCommand(cmd)
		if out, err := cmd.Output(); err == nil {
			return localeProfile{UserLanguages: parseLocaleWords(string(out))}
		}
	default:
		cmd := exec.CommandContext(ctx, "locale")
		hideCommand(cmd)
		if out, err := cmd.Output(); err == nil {
			return parseLocaleOutput(string(out))
		}
	}
	return localeProfile{}
}

func systemDNSServers() []string {
	var cmd *exec.Cmd
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", "(Get-DnsClientServerAddress | Select-Object -ExpandProperty ServerAddresses) -join ','")
	case "darwin":
		cmd = exec.CommandContext(ctx, "scutil", "--dns")
	default:
		b, err := os.ReadFile("/etc/resolv.conf")
		if err != nil {
			return nil
		}
		return parseIPs(string(b))
	}
	hideCommand(cmd)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return parseIPs(string(out))
}

func systemProxy() string {
	if runtime.GOOS == "windows" {
		cfg, err := readSystemProxy()
		if err != nil {
			return ""
		}
		return systemProxySummary(cfg)
	}
	var cmd *exec.Cmd
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "scutil", "--proxy")
	default:
		return ""
	}
	hideCommand(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(out))
	if len(s) > 600 {
		s = s[:600]
	}
	return redact.Text(s)
}

func systemProxySummary(cfg systemProxyConfig) string {
	// Never include raw proxy strings; they can have scheme-less userinfo.
	b, _ := json.Marshal(map[string]any{"proxy_enabled": cfg.Enabled, "proxy_server_configured": cfg.Server != "", "pac_configured": cfg.PACConfigured, "auto_detect": cfg.AutoDetect, "bypass_configured": cfg.Bypass != ""})
	return string(b)
}

func parseIPs(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == ',' || r == ';' }) {
		f = strings.Trim(f, "[]()\"")
		if net.ParseIP(strings.Split(f, "%")[0]) != nil && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}
func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func compactMap(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		if strings.TrimSpace(v) != "" {
			out[k] = strings.TrimSpace(v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mapKeys(in map[string]string) []string {
	out := make([]string, 0, len(in))
	for k := range in {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func parseLocaleWords(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == ',' || r == ';' || r == '(' || r == ')' || r == '"' || r == '\''
	}) {
		f = strings.TrimSpace(f)
		if len(f) >= 2 && (strings.Contains(f, "-") || strings.Contains(f, "_")) {
			out = append(out, f)
		}
	}
	return uniqueStrings(out)
}

func parseLocaleOutput(s string) localeProfile {
	lp := localeProfile{}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), "\"")
		switch k {
		case "LANG":
			lp.Culture = v
		case "LC_ALL", "LC_CTYPE":
			if lp.SystemLocale == "" {
				lp.SystemLocale = v
			}
		}
	}
	if lp.Culture != "" {
		lp.UserLanguages = []string{lp.Culture}
	}
	return lp
}
func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}
func containsRegion(s string) bool {
	return strings.Contains(s, "region") || strings.Contains(s, "country") || strings.Contains(s, "territory") || strings.Contains(s, "not available")
}
func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return fmt.Sprintf("0x%x", v)
}

var _ = x509.Certificate{}
