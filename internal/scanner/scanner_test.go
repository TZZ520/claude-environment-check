package scanner

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"claude-environment-check/internal/model"
)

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

func TestEndpointStatusDoesNotTreatLimitsAsPass(t *testing.T) {
	for _, status := range []int{403, 429, 451} {
		if got := classifyEndpointStatus(status); got != "limited" {
			t.Errorf("HTTP %d = %s", status, got)
		}
	}
	if classifyEndpointStatus(401) != "reachable" || classifyEndpointStatus(503) != "failed" {
		t.Fatal("unexpected endpoint classification")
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
