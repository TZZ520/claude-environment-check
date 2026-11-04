package redact

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(sk-ant-[a-z0-9_-]{8,})`),
	regexp.MustCompile(`(?i)(authorization|x-api-key|proxy-authorization)\s*[:=]\s*(?:(?:bearer|basic)\s+)?[^\s,;]+`),
}

var urlPattern = regexp.MustCompile(`(?i)\b(?:https?|socks5h?)://[^\s"'<>]+`)

func Proxy(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "<configured>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func Text(s string) string {
	s = urlPattern.ReplaceAllStringFunc(s, Proxy)
	for _, re := range secretPatterns {
		s = re.ReplaceAllStringFunc(s, func(v string) string {
			if strings.Contains(strings.ToLower(v), "authorization") || strings.Contains(strings.ToLower(v), "api-key") {
				return "<redacted-header>"
			}
			return "<redacted-secret>"
		})
	}
	return s
}

func JSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	// Decode before redacting: text replacement on serialized JSON can consume
	// structural quotes. UseNumber avoids rounding large integers via float64.
	var decoded any
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, err
	}
	return json.MarshalIndent(redactValue(decoded), "", "  ")
}

func redactValue(v any) any {
	switch value := v.(type) {
	case string:
		return Text(value)
	case []any:
		for i := range value {
			value[i] = redactValue(value[i])
		}
	case map[string]any:
		redacted := make(map[string]any, len(value))
		for key, item := range value {
			if sensitiveKey(key) && item != nil {
				redacted[Text(key)] = "<redacted-secret>"
			} else {
				redacted[Text(key)] = redactValue(item)
			}
		}
		return redacted
	}
	return v
}

func sensitiveKey(key string) bool {
	key = strings.ReplaceAll(strings.ToLower(key), "-", "_")
	switch key {
	case "authorization", "proxy_authorization", "x_api_key", "api_key", "apikey", "password", "access_token", "refresh_token", "client_secret":
		return true
	}
	return false
}
