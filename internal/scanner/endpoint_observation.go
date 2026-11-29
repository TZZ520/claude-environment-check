package scanner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"claude-environment-check/internal/redact"
)

type stageObservation struct {
	State string `json:"state"`
	MS    *int64 `json:"ms,omitempty"`
}

type requestObservation struct {
	mu                 sync.Mutex
	started            map[string]time.Time
	stages             map[string]stageObservation
	tlsCount           int
	proxyConnectStatus int
	proxy              string
}

type observationKey struct{}

func newObservation() *requestObservation {
	t := &requestObservation{started: map[string]time.Time{}, stages: map[string]stageObservation{}, proxy: "direct"}
	for _, stage := range []string{"dns", "tcp", "tls", "first_byte"} {
		t.stages[stage] = stageObservation{State: "not_observed"}
	}
	return t
}

func (t *requestObservation) start(stage string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stages[stage].State == "ok" {
		return
	}
	t.started[stage] = time.Now()
	t.stages[stage] = stageObservation{State: "pending"}
}
func (t *requestObservation) finish(stage string, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	start, ok := t.started[stage]
	if !ok || t.stages[stage].State == "ok" {
		return
	}
	ms := time.Since(start).Milliseconds()
	state := "ok"
	if err != nil {
		state = "failed"
	}
	t.stages[stage] = stageObservation{state, &ms}
}

// HTTPS 代理的第一次 TLS 握手针对代理本身，第二次才针对目标服务器。
func (t *requestObservation) tlsStage() string {
	if strings.HasPrefix(t.proxy, "https://") && t.tlsCount == 1 {
		return "proxy_tls"
	}
	return "tls"
}

func recordProxyConnect(ctx context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
	if obs, ok := ctx.Value(observationKey{}).(*requestObservation); ok {
		obs.mu.Lock()
		obs.proxyConnectStatus = resp.StatusCode
		obs.mu.Unlock()
	}
	return nil
}
func (t *requestObservation) hooks() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { t.start("dns") },
		DNSDone:           func(d httptrace.DNSDoneInfo) { t.finish("dns", d.Err) },
		ConnectStart:      func(string, string) { t.start("tcp") },
		ConnectDone:       func(_, _ string, err error) { t.finish("tcp", err) },
		TLSHandshakeStart: func() { t.mu.Lock(); t.tlsCount++; stage := t.tlsStage(); t.mu.Unlock(); t.start(stage) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			t.mu.Lock()
			stage := t.tlsStage()
			t.mu.Unlock()
			t.finish(stage, err)
		},
		GotConn: func(i httptrace.GotConnInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if i.Reused {
				for _, s := range []string{"dns", "tcp", "tls"} {
					t.stages[s] = stageObservation{State: "reused"}
				}
			}
		},
		WroteRequest: func(i httptrace.WroteRequestInfo) {
			if i.Err == nil {
				t.start("first_byte")
			}
		},
		GotFirstResponseByte: func() { t.finish("first_byte", nil) },
	}
}

// 从 Transport 实际发出的逐目标代理解析获取结果，避免重复运行 PAC。
func observeProxy(resolve func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		u, err := resolve(req)
		if t, ok := req.Context().Value(observationKey{}).(*requestObservation); ok {
			t.mu.Lock()
			switch {
			case err != nil:
				t.proxy = "unknown"
			case u == nil:
				t.proxy = "direct"
			default:
				t.proxy = redact.Proxy(u.String())
			}
			t.mu.Unlock()
		}
		return u, err
	}
}
func traceRequest(client *http.Client, req *http.Request) (*http.Response, map[string]any, error) {
	obs := newObservation()
	ctx := context.WithValue(req.Context(), observationKey{}, obs)
	ctx = httptrace.WithClientTrace(ctx, obs.hooks())
	resp, err := client.Do(req.WithContext(ctx))
	item := map[string]any{"target": req.URL.Scheme + "://" + req.URL.Host + req.URL.EscapedPath()}
	obs.mu.Lock()
	defer obs.mu.Unlock()
	item["proxy"] = obs.proxy
	if obs.proxyConnectStatus != 0 {
		item["proxy_connect_status"] = obs.proxyConnectStatus
	}
	stages := map[string]stageObservation{}
	for k, v := range obs.stages {
		stages[k] = v
	}
	if err != nil {
		failStage := "http"
		switch {
		case obs.proxy == "unknown" || (obs.proxyConnectStatus != 0 && obs.proxyConnectStatus != 200):
			failStage = "proxy"
		case stages["proxy_tls"].State == "failed" || stages["proxy_tls"].State == "pending":
			failStage = "proxy_tls"
		case stages["tls"].State == "failed" || stages["tls"].State == "pending":
			failStage = "tls"
		case stages["tcp"].State == "failed" || stages["tcp"].State == "pending":
			failStage = "tcp"
		case stages["dns"].State == "failed" || stages["dns"].State == "pending":
			failStage = "dns"
		case stages["first_byte"].State == "pending":
			failStage = "first_byte"
		}
		if obs.proxy != "direct" && obs.proxy != "unknown" && failStage == "dns" {
			failStage = "proxy"
		}
		if start, ok := obs.started[failStage]; ok && stages[failStage].State == "pending" {
			ms := time.Since(start).Milliseconds()
			stages[failStage] = stageObservation{"failed", &ms}
		}
		item["failure_stage"] = failStage
		item["error"] = transportError(err)
		var verify *tls.CertificateVerificationError
		if failStage == "tls" && errors.As(err, &verify) {
			item["certificate_verified"] = false
			if len(verify.UnverifiedCertificates) > 0 {
				item["certificate_expires"] = verify.UnverifiedCertificates[0].NotAfter.UTC().Format(time.RFC3339)
			}
		}
	}
	if obs.proxy != "direct" && obs.proxy != "unknown" {
		// httptrace 只能记录连接代理时的本地 DNS；不把它当成目标的 DNS。
		stages["dns"] = stageObservation{State: "proxy_side"}
	}
	item["stages"] = stages
	if resp != nil {
		item["status"] = resp.StatusCode
		item["interpretation"] = classifyEndpointStatus(resp.StatusCode)
		if cs := resp.TLS; cs != nil {
			item["certificate_verified"] = len(cs.VerifiedChains) > 0
			if len(cs.PeerCertificates) > 0 {
				item["certificate_expires"] = cs.PeerCertificates[0].NotAfter.UTC().Format(time.RFC3339)
			}
		}
	}
	return resp, item, err
}
func transportError(err error) string {
	var ce *tls.CertificateVerificationError
	var de *net.DNSError
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "请求已取消"
	case errors.As(err, &ce):
		var ci x509.CertificateInvalidError
		if errors.As(ce.Err, &ci) && ci.Reason == x509.Expired {
			return "证书已过期或尚未生效"
		}
		return "证书校验失败"
	case errors.As(err, &de):
		return "DNS 解析失败"
	case errors.As(err, &ne) && ne.Timeout():
		return "请求超时"
	default:
		return redact.Text(err.Error())
	}
}

// 响应内容只读取有限长度。只接受已知字段值，防止服务把敏感正文放进报告。
func describeAPIResponse(resp *http.Response, item map[string]any) {
	switch resp.Header.Get("X-Should-Retry") {
	case "true":
		item["should_retry"] = true
	case "false":
		item["should_retry"] = false
	}
	if r := strings.TrimSpace(resp.Header.Get("Retry-After")); r != "" {
		if n, err := strconv.ParseUint(r, 10, 31); err == nil {
			item["retry_after"] = strconv.FormatUint(n, 10)
		} else if d, err := http.ParseTime(r); err == nil {
			item["retry_after"] = d.UTC().Format(http.TimeFormat)
		}
	}
	if resp.StatusCode < 400 || resp.Body == nil {
		return
	}
	var envelope struct {
		Error struct {
			Type    string `json:"type"`
			Code    string `json:"code"`
			Message string `json:"message"`
			Details struct {
				Code string `json:"error_code"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&envelope); err != nil {
		return
	}
	switch envelope.Error.Type {
	case "invalid_request_error", "authentication_error", "billing_error", "permission_error", "not_found_error", "conflict_error", "request_too_large", "rate_limit_error", "api_error", "timeout_error", "overloaded_error":
		item["error_type"] = envelope.Error.Type
	}
	code := firstNonEmpty(envelope.Error.Details.Code, envelope.Error.Code)
	switch code {
	case "enforced_spend_limit_reached", "rate_limit_exceeded", "usage_tier_spend_limit_reached", "spend_limit_exceeded", "organization_spend_limit_reached", "workspace_spend_limit_reached", "contract_spend_limit_reached", "credit_balance_too_low", "insufficient_quota", "ramp_limit_exceeded", "request_body_too_large_after_decoding", "claude_code_key_creator_not_member":
		item["error_code"] = code
	}
	if detail := documentedResponseDetail(resp.StatusCode, envelope.Error.Type, envelope.Error.Message); detail != "" {
		item["response_detail"] = detail
	}
}

// 仅保存官方文档明确列出的消息前缀所对应的类别。
func documentedResponseDetail(status int, typ, message string) string {
	if status == 400 && typ == "invalid_request_error" {
		switch {
		case strings.HasPrefix(message, "You have reached your specified workspace API usage limits"):
			return "workspace_spend_limit"
		case strings.HasPrefix(message, "You have reached your specified API usage limits"):
			return "organization_spend_limit"
		}
	}
	if status == 401 && typ == "authentication_error" && strings.HasPrefix(message, "CORS requests are not allowed for this Organization") {
		return "browser_origin_restricted"
	}
	return ""
}

func classifyEndpointStatus(code int) string {
	switch code {
	case 401:
		return "authentication_required"
	case 402:
		return "billing_required"
	case 403:
		return "forbidden"
	case 404:
		return "not_found"
	case 413:
		return "payload_too_large"
	case 429:
		return "rate_or_quota_limit"
	case 451:
		return "legal_restriction"
	case 504:
		return "upstream_timeout"
	case 529:
		return "overloaded"
	}
	switch {
	case code >= 200 && code < 300:
		return "ok"
	case code >= 300 && code < 400:
		return "redirect"
	case code >= 400 && code < 500:
		return "client_error"
	case code >= 500 && code < 600:
		return "server_error"
	default:
		return "unknown"
	}
}
func apiStatusSummary(name string, item map[string]any) string {
	status, _ := item["status"].(int)
	msg := fmt.Sprintf("%s HTTP %d", name, status)
	if t, ok := item["error_type"].(string); ok {
		msg += " " + t
	}
	if code, ok := item["error_code"].(string); ok {
		if strings.Contains(code, "spend_limit") {
			msg += "，达到支出额度限制"
		} else if code == "ramp_limit_exceeded" {
			msg += "，请求量增长触发限流"
		}
		msg += " (" + code + ")"
	}
	if status == 429 && item["error_code"] == nil {
		msg += "，具体限额原因待确认"
	}
	if retry, ok := item["retry_after"].(string); ok {
		msg += "，Retry-After " + retry
	}
	switch item["response_detail"] {
	case "organization_spend_limit":
		msg += "，达到组织自设支出上限"
	case "workspace_spend_limit":
		msg += "，达到工作区自设支出上限"
	case "browser_origin_restricted":
		msg += "，组织设置限制浏览器直接访问"
	}
	if hint, ok := item["should_retry"].(bool); ok && !hint {
		msg += "，响应明确建议停止重试"
	}
	return msg
}
func configuredOrigin(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "<invalid>"
	}
	return u.Scheme + "://" + u.Host
}
