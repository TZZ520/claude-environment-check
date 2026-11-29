package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"claude-environment-check/internal/model"
	"claude-environment-check/internal/redact"
	"github.com/miekg/dns"
)

const dnsTarget = "api.anthropic.com"

type dnsRow struct {
	Route      string   `json:"route"`
	Resolver   string   `json:"resolver"`
	RecordType string   `json:"record_type"`
	Status     string   `json:"status"`
	DurationMS int64    `json:"duration_ms"`
	Answers    []string `json:"answers,omitempty"`
	Proxy      string   `json:"proxy,omitempty"`
	Error      string   `json:"error,omitempty"`
	Comparison string   `json:"comparison,omitempty"`
}

type dnsService struct{ name, endpoint string }

var publicResolvers = []dnsService{
	{"cloudflare", "https://cloudflare-dns.com/dns-query"},
	{"google", "https://dns.google/dns-query"},
	{"quad9", "https://dns.quad9.net/dns-query"},
}

type systemLookup func(context.Context, string, string) ([]netip.Addr, error)

func inspectDNS(ctx context.Context, timeout time.Duration, routes []routeSpec) model.Check {
	return inspectDNSMatrix(ctx, timeout, routes, publicResolvers, net.DefaultResolver.LookupNetIP)
}

func inspectDNSMatrix(ctx context.Context, timeout time.Duration, routes []routeSpec, services []dnsService, lookup systemLookup) model.Check {
	start := time.Now()
	// 两个系统查询只代表本机解析器。经代理的 DoH 测量另列，避免误称观测到代理内部 DNS。
	rows := make([]dnsRow, 2+2*len(routes)*len(services))
	var wg sync.WaitGroup
	for i, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		row := &rows[i]
		*row = dnsRow{Route: "system", Resolver: "system", RecordType: dns.TypeToString[qt]}
		wg.Add(1)
		go func() {
			defer wg.Done()
			measureDNSRow(ctx, timeout, row, func(ctx context.Context) ([]string, error) {
				family := "ip4"
				if qt == dns.TypeAAAA {
					family = "ip6"
				}
				ips, err := lookup(ctx, family, dnsTarget)
				var dnsErr *net.DNSError
				if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
					return nil, nil // 系统 API 可能合并 NXDOMAIN 和无该类型记录。
				}
				var values []string
				for _, ip := range ips {
					if ip.IsValid() && ip.Unmap().Is4() == (qt == dns.TypeA) {
						values = append(values, ip.Unmap().String())
					}
				}
				return values, err
			})
		}()
	}
	index := 2
	for _, route := range routes {
		for _, srv := range services {
			for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
				row := &rows[index]
				index++
				*row = dnsRow{Route: route.name, Resolver: srv.name, RecordType: dns.TypeToString[qt]}
				wg.Add(1)
				go func() {
					defer wg.Done()
					measureDNSRow(ctx, timeout, row, func(ctx context.Context) ([]string, error) {
						return dohAnswers(ctx, timeout, route, srv.endpoint, qt, row)
					})
				}()
			}
		}
	}
	wg.Wait()
	check := summarizeDNS(rows)
	check.DurationMS = time.Since(start).Milliseconds()
	return check
}

func measureDNSRow(parent context.Context, timeout time.Duration, row *dnsRow, run func(context.Context) ([]string, error)) {
	if err := parent.Err(); err != nil {
		row.Status, row.Error = "not_run", "查询开始前扫描已结束"
		return
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	start := time.Now()
	values, err := run(ctx)
	row.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		row.Error = redact.Text(err.Error())
		row.Status = "error"
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout() {
			row.Status = "timeout"
		}
		return
	}
	slices.Sort(values)
	row.Answers = slices.Compact(values)
	row.Status = "no_records"
	if len(values) > 0 {
		row.Status = "answered"
	}
}

func dohAnswers(ctx context.Context, timeout time.Duration, route routeSpec, endpoint string, qt uint16, row *dnsRow) ([]string, error) {
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(dnsTarget), qt)
	query.Id = 0
	packet, err := query.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(packet))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	row.Proxy = "direct"
	if route.proxy != nil {
		proxyURL, err := route.proxy(req)
		if err != nil {
			row.Proxy = "unknown"
			return nil, fmt.Errorf("代理解析失败: %w", err)
		}
		if proxyURL != nil {
			row.Proxy = redact.Proxy(proxyURL.String())
		}
		// 同一次查询使用已观测的决定，避免 PAC 对同一目标再次解析而产生不同选择。
		route.proxy = http.ProxyURL(proxyURL)
	}
	client := makeClient(route, timeout)
	defer client.CloseIdleConnections()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("DoH 返回 HTTP %d", resp.StatusCode)
	}
	contentType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || contentType != "application/dns-message" {
		return nil, errors.New("响应不是 DNS 报文")
	}
	response, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(response) > dns.MaxMsgSize {
		return nil, errors.New("DNS 响应过大")
	}
	var msg dns.Msg
	if err := msg.Unpack(response); err != nil {
		return nil, err
	}
	if !msg.Response || msg.Truncated || msg.Id != query.Id || len(msg.Question) != 1 ||
		msg.Question[0].Qtype != qt || msg.Question[0].Qclass != dns.ClassINET ||
		!strings.EqualFold(msg.Question[0].Name, query.Question[0].Name) {
		return nil, errors.New("DNS 响应不完整或与查询不匹配")
	}
	if msg.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("DNS 返回 %s (%d)", dns.RcodeToString[msg.Rcode], msg.Rcode)
	}
	// 只使用查询目标及其 CNAME 链的记录。响应内的其他名称不能作为目标地址。
	names := map[string]string{}
	for _, rr := range msg.Answer {
		if alias, ok := rr.(*dns.CNAME); ok && alias.Hdr.Class == dns.ClassINET {
			names[strings.ToLower(alias.Hdr.Name)] = strings.ToLower(alias.Target)
		}
	}
	allowed := map[string]bool{}
	for name := strings.ToLower(query.Question[0].Name); name != "" && !allowed[name]; name = names[name] {
		allowed[name] = true
	}
	var values []string
	for _, rr := range msg.Answer {
		if !allowed[strings.ToLower(rr.Header().Name)] || rr.Header().Class != dns.ClassINET || rr.Header().Rrtype != qt {
			continue
		}
		switch ans := rr.(type) {
		case *dns.A:
			values = append(values, ans.A.String())
		case *dns.AAAA:
			values = append(values, ans.AAAA.String())
		}
	}
	return values, nil
}

func summarizeDNS(rows []dnsRow) model.Check {
	check := model.Check{ID: "dns.consistency", Category: "dns", Title: "DNS 解析对照", Source: "系统 DNS 与各路径的 DoH 响应", Weight: 15,
		Evidence: map[string]any{"target": dnsTarget, "rows": rows}}
	baseline := map[string]dnsRow{}
	for _, row := range rows {
		if row.Resolver == "system" {
			baseline[row.RecordType] = row
		}
	}
	var completed, withAddress, differences, skipped int
	for i := range rows {
		row := &rows[i]
		valid := row.Status == "answered" || row.Status == "no_records"
		if valid {
			completed++
		}
		if row.Status == "answered" {
			withAddress++
		}
		if row.Status == "not_run" {
			skipped++
		}
		if row.Resolver == "system" {
			continue
		}
		ref := baseline[row.RecordType]
		row.Comparison = "unavailable"
		if !valid || ref.Status != "answered" && ref.Status != "no_records" || len(row.Answers)+len(ref.Answers) == 0 {
			continue
		}
		row.Comparison = "different"
		for _, answer := range row.Answers {
			if slices.Contains(ref.Answers, answer) {
				row.Comparison = "overlap"
				break
			}
		}
		if row.Comparison == "different" {
			differences++
		}
	}
	check.Observed = skipped != len(rows)
	switch {
	case !check.Observed:
		check.Status, check.Summary = model.Unknown, "DNS 查询均未执行"
	case completed == 0:
		check.Status, check.Summary = model.Fail, "所有 DNS 查询均未取得有效响应，详见每项错误"
	case completed < len(rows):
		check.Status, check.Summary = model.Warn, fmt.Sprintf("DNS 查询部分完成：%d/%d 项返回有效结果", completed, len(rows))
	case withAddress == 0:
		check.Status, check.Summary = model.Fail, "所有查询均无 A 或 AAAA 地址"
	case differences > 0:
		check.Status, check.Summary = model.Warn, fmt.Sprintf("%d 项与同类型系统解析结果不同，CDN 和查询时间可能影响结果", differences)
	default:
		check.Status, check.Summary = model.Pass, fmt.Sprintf("%d 项 DNS 查询完成，有记录的地址族与系统查询结果有交集", completed)
	}
	return check
}
