package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"claude-environment-check/internal/model"
	webassets "claude-environment-check/web"
)

func localRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, "http://127.0.0.1:12345"+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:54321"
	return r
}

func TestLoopbackListenOnly(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:12345"} {
		if err := validateLoopbackListen(addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{":0", "0.0.0.0:1234", "localhost:1234", "192.168.1.1:1234", "127.0.0.1:99999"} {
		if err := validateLoopbackListen(addr); err == nil {
			t.Errorf("accepted %s", addr)
		}
	}
}

func TestLocalUIOriginAndToken(t *testing.T) {
	called := false
	ui, err := newLocalUI("127.0.0.1:12345", func(_ context.Context, o model.ScanOptions) model.Report {
		called = true
		if o.Profile != "direct" || o.TimeoutSeconds != 5 || o.PublicFallback || o.Authenticated || o.APIKey != "" || o.RunDoctor || o.ProbeURL != "" {
			t.Errorf("unexpected scan options: %+v", o)
		}
		return model.Report{Checks: []model.Check{{ID: "one", Status: model.Pass, Summary: "ok"}}}
	})
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	ui.ServeHTTP(page, localRequest("GET", "/", ""))
	if page.Code != 200 || !strings.Contains(page.Body.String(), ui.token) {
		t.Fatal("local page missing session")
	}
	if page.Header().Get("Access-Control-Allow-Origin") != "" || page.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("unexpected cross-origin policy")
	}
	body := `{"profile":"direct","timeout_seconds":5,"public_fallback":false}`
	for _, tc := range []struct{ name, host, remote, origin, token string }{
		{"bad host", "attacker.invalid:12345", "127.0.0.1:1", "http://127.0.0.1:12345", ui.token},
		{"remote", "127.0.0.1:12345", "192.0.2.1:1", "http://127.0.0.1:12345", ui.token},
		{"bad origin", "127.0.0.1:12345", "127.0.0.1:1", "https://attacker.invalid", ui.token},
		{"missing origin", "127.0.0.1:12345", "127.0.0.1:1", "", ui.token},
		{"bad token", "127.0.0.1:12345", "127.0.0.1:1", "http://127.0.0.1:12345", "incorrect"},
	} {
		r := localRequest("POST", "/api/scan", body)
		r.Host = tc.host
		r.RemoteAddr = tc.remote
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-Local-Scan-Token", tc.token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ui.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("%s: got %d", tc.name, w.Code)
		}
	}
	if called {
		t.Fatal("unauthorized request started scan")
	}
	r := localRequest("POST", "/api/scan", body)
	r.Header.Set("Origin", "http://127.0.0.1:12345")
	r.Header.Set("X-Local-Scan-Token", ui.token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ui.ServeHTTP(w, r)
	if w.Code != 200 || !json.Valid(w.Body.Bytes()) || !called {
		t.Fatalf("scan failed: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), ui.token) {
		t.Fatal("session token leaked into report")
	}
}

func TestLocalUIEmbeddedAssetsRemainSameOrigin(t *testing.T) {
	ui, err := newLocalUI("127.0.0.1:12345", func(context.Context, model.ScanOptions) model.Report { return model.Report{} })
	if err != nil {
		t.Fatal(err)
	}
	assets, err := webassets.Files()
	if err != nil {
		t.Fatal(err)
	}
	index, err := fs.ReadFile(assets, "index.html")
	if err != nil || strings.Contains(string(index), "local-session") {
		t.Fatal("standalone frontend must not contain a local token")
	}
	files, err := fs.Glob(assets, "assets/*.js")
	if err != nil || len(files) == 0 {
		t.Fatal("frontend build missing JavaScript")
	}
	r := localRequest("GET", "/"+files[0], "")
	w := httptest.NewRecorder()
	ui.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("JavaScript asset: %d", w.Code)
	}
	if strings.Contains(w.Body.String(), ui.token) {
		t.Fatal("token leaked into static asset")
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("frontend is blocked by content security policy")
	}
	r = localRequest("GET", "/"+files[0], "")
	r.Host = "attacker.invalid:12345"
	w = httptest.NewRecorder()
	ui.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("untrusted host accepted: %d", w.Code)
	}
}

func TestBrowserTLSRequiresSameOriginAndCapturesLocalClientHello(t *testing.T) {
	ui, err := newLocalUI("127.0.0.1:12345", func(context.Context, model.ScanOptions) model.Report { return model.Report{} })
	if err != nil {
		t.Fatal(err)
	}
	request := func(path, origin, token string) *http.Request {
		r := localRequest(http.MethodPost, path, `{}`)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Local-Scan-Token", token)
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	w := httptest.NewRecorder()
	ui.ServeHTTP(w, request("/api/browser-tls/start", "https://attacker.invalid", ui.token))
	if w.Code != http.StatusForbidden {
		t.Fatalf("untrusted TLS start: %d", w.Code)
	}
	w = httptest.NewRecorder()
	ui.ServeHTTP(w, request("/api/browser-tls/start", "http://127.0.0.1:12345", ui.token))
	if w.Code != http.StatusOK {
		t.Fatalf("TLS start: %d %s", w.Code, w.Body.String())
	}
	var start struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	host, _, err := net.SplitHostPort(start.Address)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("not loopback: %q", start.Address)
	}
	conn, err := net.DialTimeout("tcp", start.Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12})
	_ = tlsConn.Handshake() // Expected to fail after sending ClientHello; no certificate is trusted.
	_ = tlsConn.Close()
	w = httptest.NewRecorder()
	ui.ServeHTTP(w, request("/api/browser-tls/result", "http://127.0.0.1:12345", ui.token))
	if w.Code != http.StatusOK {
		t.Fatalf("TLS result: %d %s", w.Code, w.Body.String())
	}
	var result struct {
		JA3     string `json:"ja3"`
		JA3Hash string `json:"ja3_hash"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.JA3 == "" || result.JA3Hash == "" {
		t.Fatalf("missing TLS fingerprint: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), ui.token) {
		t.Fatal("session token leaked")
	}
}

func TestLocalUIRejectsExtraOptionsAndConcurrentScan(t *testing.T) {
	started := make(chan struct{})
	stop := make(chan struct{})
	ui, _ := newLocalUI("127.0.0.1:12345", func(ctx context.Context, _ model.ScanOptions) model.Report {
		close(started)
		select {
		case <-stop:
		case <-ctx.Done():
		}
		return model.Report{}
	})
	request := func(body string) *http.Request {
		r := localRequest("POST", "/api/scan", body)
		r.Header.Set("Origin", "http://127.0.0.1:12345")
		r.Header.Set("X-Local-Scan-Token", ui.token)
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	w := httptest.NewRecorder()
	ui.ServeHTTP(w, request(`{"profile":"all","timeout_seconds":8,"api_key":"not-allowed"}`))
	if w.Code != 400 {
		t.Fatalf("sensitive field accepted: %d", w.Code)
	}
	first := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		ui.ServeHTTP(first, request(`{"profile":"all","timeout_seconds":8,"public_fallback":true}`))
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("scan did not start")
	}
	w = httptest.NewRecorder()
	ui.ServeHTTP(w, request(`{"profile":"all","timeout_seconds":8,"public_fallback":true}`))
	if w.Code != http.StatusConflict {
		t.Fatalf("concurrent request: %d", w.Code)
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("scan did not finish")
	}
}

func TestLocalUICancelledRequestStopsWaiting(t *testing.T) {
	started := make(chan struct{})
	ui, _ := newLocalUI("127.0.0.1:12345", func(ctx context.Context, _ model.ScanOptions) model.Report {
		close(started)
		<-ctx.Done()
		return model.Report{}
	})
	ctx, cancel := context.WithCancel(context.Background())
	r := localRequest("POST", "/api/scan", `{"profile":"direct","timeout_seconds":1,"public_fallback":false}`).WithContext(ctx)
	r.Header.Set("Origin", "http://127.0.0.1:12345")
	r.Header.Set("X-Local-Scan-Token", ui.token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { ui.ServeHTTP(w, r); close(done) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("scan did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled request remained blocked")
	}
	if w.Code != http.StatusGatewayTimeout && w.Code != http.StatusOK {
		t.Fatalf("unexpected result %d", w.Code)
	}
}
