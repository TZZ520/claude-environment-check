package redact

import (
	"claude-environment-check/internal/model"
	"encoding/json"
	"strings"
	"testing"
)

func TestOfficialEvidenceProjection(t *testing.T) {
	r := model.Report{Checks: []model.Check{
		{ID: "network.certificates", Evidence: map[string]any{"ca_state": "valid", "ca_count": 3, "client_cert_expired": -1, "key_state": "private-path", "path": "private-path"}},
		{ID: "anthropic.access", Evidence: map[string]any{"should_retry": false, "response_detail": "workspace_spend_limit", "error_code": "ramp_limit_exceeded", "message": "private-path"}},
	}}
	b, err := ShareJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var shared model.Report
	if err := json.Unmarshal(b, &shared); err != nil {
		t.Fatal(err)
	}
	if len(shared.Checks) != 2 {
		t.Fatal("缺少证据行")
	}
	cert := shared.Checks[0].Evidence
	if cert["ca_state"] != "valid" || cert["ca_count"] != float64(3) || cert["key_state"] != nil || cert["client_cert_expired"] != nil {
		t.Fatal("证书字段筛选错误")
	}
	api := shared.Checks[1].Evidence
	if api["should_retry"] != false || api["response_detail"] != "workspace_spend_limit" || api["error_code"] != "ramp_limit_exceeded" {
		t.Fatal("错误响应字段丢失")
	}
	if strings.Contains(string(b), "private-path") {
		t.Fatal("导出含原始字段")
	}
}
