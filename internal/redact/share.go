package redact

import (
	"claude-environment-check/internal/model"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ShareJSON builds a portable report from known fields. Diagnostic strings may
// contain local addresses, account names and URLs, so no free text is copied.
func ShareJSON(r model.Report) ([]byte, error) {
	share := model.Report{SchemaVersion: model.SchemaVersion, ToolVersion: model.ToolVersion, RulesVersion: model.RulesVersion, GeneratedAt: r.GeneratedAt, DurationMS: r.DurationMS, Coverage: r.Coverage, Routes: []model.Route{}, Checks: []model.Check{}}
	for _, route := range r.Routes {
		if knownRoute(route.Name) {
			share.Routes = append(share.Routes, model.Route{Name: route.Name, HTTPStatus: route.HTTPStatus, LatencyMS: route.LatencyMS, WebSocket: validStatus(route.WebSocket)})
		}
	}
	for _, check := range r.Checks {
		if !knownCheck(check.ID) {
			continue
		}
		b, err := json.Marshal(check.Evidence)
		if err != nil {
			return nil, err
		}
		var values map[string]any
		if err = json.Unmarshal(b, &values); err != nil {
			return nil, err
		}
		check = model.Check{ID: check.ID, Title: check.ID, Status: validStatus(check.Status), Observed: check.Observed, Weight: check.Weight, DurationMS: check.DurationMS, Evidence: safeEvidence(values)}
		share.Checks = append(share.Checks, check)
	}
	return json.MarshalIndent(share, "", "  ")
}

func validStatus(s model.Status) model.Status {
	switch s {
	case model.Pass, model.Fail, model.Warn:
		return s
	}
	return model.Unknown
}
func member(s, list string) bool {
	for _, v := range strings.Fields(list) {
		if s == v {
			return true
		}
	}
	return false
}
func knownRoute(s string) bool { return member(s, "direct environment windows-system system browser") }
func knownCheck(id string) bool {
	const ids = "system.readiness network.config network.certificates system.proxy claude.auth_status anthropic.authenticated claude.doctor route.consistency egress.ip_type dns.consistency anthropic.access tls.integrity websocket.access"
	if member(id, ids) {
		return true
	}
	prefix, rest, _ := strings.Cut(id, ".")
	mid, route, ok := strings.Cut(rest, ".")
	return ok && member(prefix+"."+mid, "anthropic.access tls.integrity websocket.access") && knownRoute(route)
}

func safeEvidence(input map[string]any) map[string]any {
	out := map[string]any{}
	for key, v := range input {
		switch value := v.(type) {
		case map[string]any:
			if knownCheck(key) || member(key, "attempts root models-no-key proxy_tls models models-authenticated messages-authenticated authenticated probe postman echo dns tcp tls first_byte stages evidence ws.postman-echo.com echo.websocket.events wss://ws.postman-echo.com/raw wss://echo.websocket.events/") {
				out[key] = safeEvidence(value)
			}
		case []any:
			if key == "answers" {
				out["answer_count"] = len(value)
			}
			if key == "rows" {
				rows := make([]map[string]any, 0, len(value))
				for _, r := range value {
					if obj, ok := r.(map[string]any); ok {
						rows = append(rows, safeEvidence(obj))
					}
				}
				out[key] = rows
			}
		case float64:
			if member(key, "ca_count ca_expired ca_future client_cert_count client_cert_expired client_cert_future") && value >= 0 && value <= 1048576 && value == math.Trunc(value) {
				out[key] = value
			}
			if member(key, "status status_code http_status answer_count proxy_status proxy_connect_status duration_ms ms retry_after_seconds") {
				out[key] = value
			}
		case bool:
			if member(key, "observed certificate_verified not_attempted loggedIn logged_in enabled should_retry stream_error pac_configured auto_detect manual_server_configured bypass_configured probe_observed") {
				out[key] = value
			}
		case string:
			switch key {
			case "ca_state", "client_cert_state":
				if member(value, "unset valid expired not_yet_valid mixed_validity invalid_pem partial_pem missing unreadable unsafe_path size_limit key_path") {
					out[key] = value
				}
			case "key_state":
				if member(value, "unset present empty missing unreadable unsafe_path") {
					out[key] = value
				}
			case "pair_state":
				if member(value, "not_configured incomplete both_configured") {
					out[key] = value
				}
			case "response_detail":
				if member(value, "organization_spend_limit workspace_spend_limit browser_origin_restricted") {
					out[key] = value
				}
			}
			if member(key, "status state failure_stage interpretation error_type error_code resolver route record_type comparison") &&
				member(value, "pass warn fail unknown direct system environment windows-system system cloudflare google quad9 A AAAA overlap different unavailable answered no_records timeout error not_run pending not_observed proxy_side reused cancelled success ok observed completed failed skipped unobserved proxy_dns dns tcp tls first_byte proxy_tls proxy_connect proxy http websocket proxy_resolution authentication_required forbidden not_found rate_or_quota_limit legal_restriction overloaded redirect client_error server_error response transport conflict_error request_too_large enforced_spend_limit_reached rate_limit_exceeded usage_tier_spend_limit_reached spend_limit_exceeded organization_spend_limit_reached workspace_spend_limit_reached contract_spend_limit_reached credit_balance_too_low insufficient_quota authentication_error permission_error rate_limit_error overloaded_error invalid_request_error not_found_error api_error billing_error timeout_error billing_required payload_too_large upstream_timeout ramp_limit_exceeded request_body_too_large_after_decoding claude_code_key_creator_not_member") {
				out[key] = value
			}
			if key == "retry_after" {
				if n, err := strconv.ParseUint(value, 10, 31); err == nil {
					out["retry_after_seconds"] = n
				} else if d, err := http.ParseTime(value); err == nil {
					out["retry_after_date"] = d.UTC().Format(time.RFC3339)
				}
			}
			if key == "certificate_expires" {
				if t, err := time.Parse(time.RFC3339, value); err == nil {
					out[key] = t.UTC().Format(time.RFC3339)
				}
			}
		}
	}
	return out
}
