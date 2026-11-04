package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProxyCredentialsRemoved(t *testing.T) {
	got := Proxy("http://alice:secret@127.0.0.1:7890/path?q=1")
	if strings.Contains(got, "alice") || strings.Contains(got, "secret") || strings.Contains(got, "q=1") {
		t.Fatalf("not redacted: %s", got)
	}
}

func TestJSONRedactsValuesWithoutBreakingStructureOrNumbers(t *testing.T) {
	input := map[string]any{
		"error":  "Authorization: Bearer abc",
		"nested": []any{map[string]any{"x-api-key": "private-key", "url": "http://alice:pass@localhost/?token=private"}},
		"large":  json.Number("9007199254740993"),
		"quote":  "quoted \"text\"",
	}
	got, err := JSON(input)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(got) {
		t.Fatalf("invalid JSON: %s", got)
	}
	for _, secret := range []string{"Bearer abc", "private-key", "alice", "pass@", "token=private"} {
		if strings.Contains(string(got), secret) {
			t.Fatalf("secret %q remained in %s", secret, got)
		}
	}
	if !strings.Contains(string(got), "9007199254740993") {
		t.Fatalf("large integer changed: %s", got)
	}
	var parsed map[string]any
	if err := json.Unmarshal(got, &parsed); err != nil || parsed["quote"] != input["quote"] {
		t.Fatalf("could not recover data: %v, %v", parsed, err)
	}
}
func TestSecretsRemovedFromText(t *testing.T) {
	got := Text("Authorization: Bearer abc x-api-key=secret sk-ant-api03-example123")
	for _, v := range []string{"Bearer abc", "=secret", "sk-ant-api03-example123"} {
		if strings.Contains(got, v) {
			t.Fatalf("secret remained: %s", got)
		}
	}
}

func TestCredentialAndQueryAreRemovedFromURLInErrorText(t *testing.T) {
	got := Text("proxy http://alice:password123@localhost:7890/?token=private123 failed; Authorization: Bearer bearer123")
	for _, v := range []string{"alice", "password123", "private123", "bearer123", "token="} {
		if strings.Contains(got, v) {
			t.Fatalf("secret %q remained: %s", v, got)
		}
	}
}
