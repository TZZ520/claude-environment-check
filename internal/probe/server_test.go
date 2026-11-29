package probe

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestSessionAndObserve(t *testing.T) {
	s, err := New(Config{Zone: "dns.test.", TTL: time.Minute, Secret: []byte("01234567890123456789012345678901")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/v1/session", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&created)
	_ = resp.Body.Close()
	if created.Token == "" {
		t.Fatal("missing token")
	}
	resp, err = http.Get(ts.URL + "/v1/observe?session=" + created.Token)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}

func TestInvalidSessionRejected(t *testing.T) {
	s, _ := New(Config{Secret: []byte("01234567890123456789012345678901")})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/observe?session=bad.token", nil)
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d", rr.Code)
	}
}

func TestJA3ParserRejectsGarbage(t *testing.T) {
	if fp := parseJA3([]byte("not tls")); fp.Hash != "" {
		t.Fatal("unexpected fingerprint")
	}
}

func TestCORSPreflight(t *testing.T) {
	s, err := New(Config{Zone: "dns.test.", TTL: time.Minute, Secret: []byte("01234567890123456789012345678901")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodOptions, "/v1/observe", nil)
	req.Header.Set("Origin", "https://example.test")
	req.Header.Set("Access-Control-Request-Method", "GET")
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("got %d", rr.Code)
	}
	if rr.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("missing CORS allow origin")
	}
	if rr.Header().Get("Access-Control-Allow-Methods") == "" {
		t.Fatalf("missing CORS methods")
	}
}

func TestDNSObservationUsesCaseInsensitiveDNSLabel(t *testing.T) {
	s, err := New(Config{Zone: "dns.test", TTL: time.Minute, Secret: []byte("01234567890123456789012345678901"), AnswerIPv4: net.ParseIP("192.0.2.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	response, err := http.Post(ts.URL+"/v1/session", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	var session struct {
		Token   string `json:"token"`
		DNSName string `json:"dns_name"`
	}
	if err = json.NewDecoder(response.Body).Decode(&session); err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if session.Token == "" || session.DNSName == "" {
		t.Fatalf("missing session data: %+v", session)
	}
	label := strings.SplitN(session.DNSName, ".", 2)[0]
	originalID, err := hex.DecodeString(label)
	if err != nil || string(originalID) != strings.SplitN(session.Token, ".", 2)[0] {
		t.Fatalf("DNS label does not preserve token identity: %q", label)
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsServer := &dns.Server{PacketConn: conn, Handler: s.DNSHandler()}
	go func() { _ = dnsServer.ActivateAndServe() }()
	defer dnsServer.Shutdown()
	query := new(dns.Msg)
	query.SetQuestion(strings.ToUpper(session.DNSName), dns.TypeA)
	msg, _, err := (&dns.Client{Timeout: 3 * time.Second}).Exchange(query, conn.LocalAddr().String())
	if err != nil || msg.Rcode != dns.RcodeSuccess || len(msg.Answer) != 1 {
		t.Fatalf("DNS query failed: response=%v error=%v", msg, err)
	}
	response, err = http.Get(ts.URL + "/v1/session/" + url.PathEscape(session.Token) + "/dns")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var observed struct {
		Observed   bool   `json:"observed"`
		ResolverIP string `json:"resolver_ip"`
	}
	if err := json.NewDecoder(response.Body).Decode(&observed); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !observed.Observed || observed.ResolverIP != "127.0.0.1" {
		t.Fatalf("observation status=%d result=%+v", response.StatusCode, observed)
	}
	s.mu.Lock()
	s.sessions[string(originalID)].Expires = time.Now().Add(-time.Second)
	s.mu.Unlock()
	msg, _, err = (&dns.Client{Timeout: 3 * time.Second}).Exchange(query, conn.LocalAddr().String())
	if err != nil || msg.Rcode != dns.RcodeNameError || len(msg.Answer) != 0 {
		t.Fatalf("expired session still resolved: response=%v error=%v", msg, err)
	}
}

func TestDNSDisabledDoesNotReturnInvalidName(t *testing.T) {
	s, err := New(Config{Secret: []byte("01234567890123456789012345678901")})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/session", nil))
	var session struct {
		Token   string `json:"token"`
		DNSName string `json:"dns_name"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&session); err != nil {
		t.Fatal(err)
	}
	if session.Token == "" || session.DNSName != "" {
		t.Fatalf("disabled DNS produced unexpected session: %+v", session)
	}
	if err := s.RunDNS(context.Background(), "127.0.0.1:0"); err == nil {
		t.Fatal("DNS server should reject empty zone")
	}
}
