//go:build windows

package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// 可选的真实 WinHTTP PAC 验收，仅从本机测试服务器获取脚本。
func TestWinHTTPLoopbackPAC(t *testing.T) {
	if os.Getenv("CEC_TEST_NATIVE_PAC") != "1" {
		t.Skip("设置 CEC_TEST_NATIVE_PAC=1 执行本机原生 PAC 集成测试")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		_, _ = w.Write([]byte("function FindProxyForURL(url, host) { if (host == 'one.example.invalid') return 'PROXY 127.0.0.1:19080'; return 'DIRECT'; }"))
	}))
	defer server.Close()
	fn := systemProxyResolver(systemProxyConfig{PACConfigured: true, PACURL: server.URL + "/selected.pac"})
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	for host, want := range map[string]string{"one.example.invalid": "http://127.0.0.1:19080", "two.example.invalid": ""} {
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/resource", nil)
		selected, err := fn(req)
		if err != nil {
			t.Fatalf("本机 WinHTTP PAC 解析失败: %v", err)
		}
		got := ""
		if selected != nil {
			got = selected.String()
		}
		if got != want {
			t.Errorf("PAC target %s: got %s", host, got)
		}
	}
}
