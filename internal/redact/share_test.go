package redact

import (
	"claude-environment-check/internal/model"
	"strings"
	"testing"
)

func TestShareOmitsPrivateFieldsButKeepsDNSFailure(t *testing.T) {
	r := model.Report{Platform: model.Platform{Hostname: "private-system"}, Checks: []model.Check{{ID: "dns.consistency", Status: model.Warn, Summary: "sk-private-example", Evidence: map[string]any{"rows": []any{map[string]any{"resolver": "quad9", "record_type": "AAAA", "status": "timeout", "error": "private-system (192.168.1.2)", "answers": []string{"192.168.1.2"}}}}}}}
	b, err := ShareJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"private-system", "192.168.1.2", "sk-private-example"} {
		if strings.Contains(string(b), s) {
			t.Fatalf("shared private value")
		}
	}
	for _, s := range []string{"quad9", "AAAA", "timeout"} {
		if !strings.Contains(string(b), s) {
			t.Fatalf("lost evidence %s", s)
		}
	}
}
