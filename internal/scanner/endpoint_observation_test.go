package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocalTLSTraceAndExpiredCertificate(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer s.Close()
	for _, expired := range []bool{false, true} {
		tr := s.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		if expired {
			tr.TLSClientConfig.Time = func() time.Time { return s.Certificate().NotAfter.Add(time.Hour) }
		}
		client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
		req, _ := http.NewRequest("GET", s.URL, nil)
		res, item, err := traceRequest(client, req)
		if res != nil {
			res.Body.Close()
		}
		tr.CloseIdleConnections()
		if item["certificate_expires"] != s.Certificate().NotAfter.UTC().Format(time.RFC3339) || item["certificate_verified"] != !expired {
			t.Fatalf("certificate detail: %v", item)
		}
		stages := item["stages"].(map[string]stageObservation)
		if stages["tcp"].State != "ok" || stages["dns"].State != "not_observed" {
			t.Fatalf("stage trace: %+v", stages)
		}
		if expired && (err == nil || item["failure_stage"] != "tls" || stages["tls"].State != "failed" || stages["first_byte"].State != "not_observed") {
			t.Fatalf("expired trace: %v", item)
		}
		if !expired && (err != nil || stages["tls"].State != "ok" || stages["first_byte"].State != "ok") {
			t.Fatalf("valid trace: %v", item)
		}
	}
}
func TestEndpointErrorAllowlist(t *testing.T) {
	for _, tc := range []struct {
		code               int
		typ, detail, retry string
	}{{401, "authentication_error", "", ""}, {403, "permission_error", "", ""}, {429, "rate_limit_error", "enforced_spend_limit_reached", ""}, {429, "rate_limit_error", "", "4"}, {429, "", "", ""}, {451, "", "", ""}, {529, "overloaded_error", "", ""}} {
		const secret = "sensitive-user-message"
		res := &http.Response{StatusCode: tc.code, Header: make(http.Header)}
		res.Header.Set("Retry-After", tc.retry)
		b, _ := json.Marshal(map[string]any{"error": map[string]any{"type": tc.typ, "message": secret, "details": map[string]string{"error_code": tc.detail}}})
		res.Body = io.NopCloser(strings.NewReader(string(b)))
		item := map[string]any{"status": tc.code}
		describeAPIResponse(res, item)
		if tc.typ != "" && item["error_type"] != tc.typ || tc.detail != "" && item["error_code"] != tc.detail || tc.retry != "" && item["retry_after"] != tc.retry {
			t.Fatalf("%v", item)
		}
		if tc.retry == "" && item["retry_after"] != nil || tc.detail == "" && item["error_code"] != nil {
			t.Fatalf("unexpected inference %v", item)
		}
		exported, _ := json.Marshal(item)
		if strings.Contains(string(exported), secret) {
			t.Fatal("returned raw error")
		}
	}
	if got := configuredOrigin("https://user:secret@example.test/secret?key=value#private"); got != "https://example.test" {
		t.Fatal(got)
	}
}
func TestAutoProxyFailureDoesNotUseDirectRoute(t *testing.T) {
	var calls atomic.Int32
	resolver := automaticProxyResolver(systemProxyConfig{PACConfigured: true}, func(systemProxyConfig, *http.Request) (*url.URL, error) {
		calls.Add(1)
		return nil, errors.New("PAC lookup failed")
	})
	client := makeClient(routeSpec{name: "windows-system", proxy: resolver}, time.Second)
	reached := false
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer s.Close()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", s.URL, nil)
	for i := 0; i < 2; i++ {
		_, row, err := traceRequest(client, req)
		if err == nil || row["failure_stage"] != "proxy" || row["proxy"] != "unknown" {
			t.Fatalf("%v", row)
		}
	}
	if reached || calls.Load() != 1 {
		t.Fatal("real request escaped failed resolution, or lookup not shared")
	}
}
func TestNoRedirectWithAPIKey(t *testing.T) {
	var hits atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer second.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, second.URL, 307) }))
	defer first.Close()
	client := makeClient(routeSpec{name: "direct"}, time.Second)
	req, _ := http.NewRequest("GET", first.URL, nil)
	req.Header.Set("x-api-key", "fixture-only")
	resp, row, err := traceRequest(client, req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if row["status"] != 307 || hits.Load() != 0 {
		t.Fatal("redirect was followed")
	}
}

func TestProxyDenialIsNotTargetHTTPResponse(t *testing.T) {
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer proxy.Close()
	u, _ := url.Parse(proxy.URL)
	client := makeClient(routeSpec{name: "test-proxy", proxy: http.ProxyURL(u)}, time.Second)
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig.RootCAs = proxy.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	req, _ := http.NewRequest("GET", "https://target.invalid/", nil)
	_, row, err := traceRequest(client, req)
	if err == nil || row["proxy_connect_status"] != 403 || row["failure_stage"] != "proxy" || row["status"] != nil {
		t.Fatalf("%+v", row)
	}
	stages := row["stages"].(map[string]stageObservation)
	if stages["proxy_tls"].State != "ok" || stages["tls"].State != "not_observed" || stages["dns"].State != "proxy_side" {
		t.Fatalf("%+v", stages)
	}
}
