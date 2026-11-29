package scanner

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"claude-environment-check/internal/model"
	"github.com/miekg/dns"
)

func ipv6Only(_ context.Context, family string, _ string) ([]netip.Addr, error) {
	if family == "ip4" {
		return nil, &net.DNSError{IsNotFound: true}
	}
	return []netip.Addr{netip.MustParseAddr("2001:db8::1")}, nil
}

func testDNSServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, err := io.ReadAll(r.Body)
		var q dns.Msg
		if err != nil || q.Unpack(buf) != nil || len(q.Question) != 1 || r.Method != http.MethodPost {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		qt := q.Question[0].Qtype
		if r.URL.Path == "/slow" && qt == dns.TypeAAAA {
			<-r.Context().Done()
			return
		}
		msg := new(dns.Msg)
		msg.SetReply(&q)
		if r.URL.Path == "/nxdomain" {
			msg.Rcode = dns.RcodeNameError
		} else if qt == dns.TypeAAAA {
			ip := "2001:db8::1"
			if r.URL.Path == "/different" {
				ip = "2001:db8::2"
			}
			msg.Answer = []dns.RR{
				&dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "cdn.example."},
				&dns.AAAA{Hdr: dns.RR_Header{Name: "cdn.example.", Rrtype: qt, Class: dns.ClassINET}, AAAA: net.ParseIP(ip)},
				&dns.AAAA{Hdr: dns.RR_Header{Name: "unrelated.example.", Rrtype: qt, Class: dns.ClassINET}, AAAA: net.ParseIP("2001:db8::999")},
			}
		}
		response, _ := msg.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
}

func TestDNSMatrixIPv6Only(t *testing.T) {
	server := testDNSServer(t)
	defer server.Close()
	c := inspectDNSMatrix(t.Context(), time.Second, []routeSpec{{name: "direct"}}, []dnsService{{"fixture", server.URL}}, ipv6Only)
	rows := c.Evidence["rows"].([]dnsRow)
	if c.Status != model.Pass || len(rows) != 4 || rows[2].Route != "direct" || rows[2].Status != "no_records" ||
		rows[3].RecordType != "AAAA" || rows[3].Comparison != "overlap" || len(rows[3].Answers) != 1 {
		t.Fatalf("IPv6-only or profile mismatch: %#v", c)
	}
}

func TestDNSMatrixRetainsPartialFailureAndDifferences(t *testing.T) {
	server := testDNSServer(t)
	defer server.Close()
	var proxyCalls atomic.Int32
	routes := []routeSpec{{name: "direct"}, {name: "windows-system", proxy: func(*http.Request) (*url.URL, error) {
		proxyCalls.Add(1)
		return nil, errors.New("PAC fixture failed")
	}}}
	c := inspectDNSMatrix(t.Context(), 400*time.Millisecond, routes, []dnsService{
		{"good", server.URL}, {"different", server.URL + "/different"}, {"slow", server.URL + "/slow"}, {"nxdomain", server.URL + "/nxdomain"},
	}, ipv6Only)
	rows := c.Evidence["rows"].([]dnsRow)
	if c.Status != model.Warn || len(rows) != 18 || proxyCalls.Load() != 8 {
		t.Fatalf("unexpected state %s; rows=%d proxy calls=%d", c.Status, len(rows), proxyCalls.Load())
	}
	for _, row := range rows {
		switch {
		case row.Route == "windows-system":
			if row.Status != "error" || row.Proxy != "unknown" || !strings.Contains(row.Error, "PAC fixture") {
				t.Fatal(row)
			}
		case row.Resolver == "nxdomain":
			if row.Status != "error" || !strings.Contains(row.Error, "NXDOMAIN") {
				t.Fatal(row)
			}
		case row.Resolver == "slow" && row.RecordType == "AAAA":
			if row.Status != "timeout" || row.Comparison != "unavailable" {
				t.Fatal(row)
			}
		case row.Resolver == "different" && row.RecordType == "AAAA":
			if row.Status != "answered" || row.Comparison != "different" {
				t.Fatal(row)
			}
		case row.Resolver == "good" && row.RecordType == "AAAA":
			if row.Comparison != "overlap" {
				t.Fatal(row)
			}
		}
	}
}

func TestDNSMatrixPreCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := inspectDNSMatrix(ctx, time.Second, []routeSpec{{name: "direct"}}, []dnsService{{"fixture", "http://127.0.0.1:1"}}, ipv6Only)
	if c.Status != model.Unknown || c.Observed {
		t.Fatal(c)
	}
	for _, row := range c.Evidence["rows"].([]dnsRow) {
		if row.Status != "not_run" {
			t.Fatalf("unexpected row: %#v", row)
		}
	}
}

func TestDNSAddressAgreementPerResolverAndFamily(t *testing.T) {
	rows := []dnsRow{
		{Route: "system", Resolver: "system", RecordType: "A", Status: "answered", Answers: []string{"192.0.2.1", "192.0.2.2"}},
		{Route: "system", Resolver: "system", RecordType: "AAAA", Status: "no_records"},
		{Route: "direct", Resolver: "one", RecordType: "A", Status: "answered", Answers: []string{"192.0.2.2"}},
		{Route: "direct", Resolver: "two", RecordType: "A", Status: "answered", Answers: []string{"192.0.2.3"}},
		{Route: "direct", Resolver: "two", RecordType: "AAAA", Status: "answered", Answers: []string{"2001:db8::1"}},
	}
	c := summarizeDNS(rows)
	if c.Status != model.Warn || rows[2].Comparison != "overlap" || rows[3].Comparison != "different" || rows[4].Comparison != "different" {
		t.Fatalf("one address overlap masked independent results: %#v", c)
	}
}
