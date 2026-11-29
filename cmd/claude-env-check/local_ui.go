package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"claude-environment-check/internal/model"
	"claude-environment-check/internal/probe"
	"claude-environment-check/internal/redact"
	"claude-environment-check/internal/scanner"
	webassets "claude-environment-check/web"
)

type scanRunner func(context.Context, model.ScanOptions) model.Report

type localUI struct {
	host       string
	token      string
	run        scanRunner
	busy       chan struct{}
	tlsMu      sync.Mutex
	tlsCapture *probe.LocalTLSCapture
	tlsCancel  context.CancelFunc
}

func serveUI(args []string) {
	fs := flag.NewFlagSet("serve-ui", flag.ExitOnError)
	addr := fs.String("listen", "127.0.0.1:0", "本机回环地址；默认随机端口")
	noOpen := fs.Bool("no-open", false, "不自动打开浏览器")
	_ = fs.Parse(args)
	if err := validateLoopbackListen(*addr); err != nil {
		fatal(err)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fatal(err)
	}
	defer ln.Close()
	host := ln.Addr().String()
	ui, err := newLocalUI(host, scanner.New().Scan)
	if err != nil {
		fatal(err)
	}
	url := "http://" + host
	fmt.Println("本机检测网页：", url)
	fmt.Println("此窗口运行期间网页可用。关闭此窗口即可停止本机服务。")
	if !*noOpen {
		openBrowser(url)
	}
	server := &http.Server{Handler: ui, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	fatal(server.Serve(ln))
}

func validateLoopbackListen(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("监听地址格式应为 127.0.0.1:端口")
	}
	ip := net.ParseIP(host)
	n, portErr := strconv.Atoi(port)
	if ip == nil || !ip.IsLoopback() || portErr != nil || n < 0 || n > 65535 {
		return errors.New("本机网页只允许使用数字回环地址及有效端口")
	}
	return nil
}

func newLocalUI(host string, run scanRunner) (*localUI, error) {
	if err := validateLoopbackListen(host); err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	return &localUI{host: host, token: base64.RawURLEncoding.EncodeToString(secret), run: run, busy: make(chan struct{}, 1)}, nil
}

func (ui *localUI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' https://127.0.0.1:* https://status.claude.com; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	remoteIP := net.ParseIP(remoteHost)
	if err != nil || remoteIP == nil || !remoteIP.IsLoopback() || r.Host != ui.host {
		http.Error(w, "不允许的本机来源", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/" {
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+ui.host {
			http.Error(w, "不允许的来源", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		assets, err := webassets.Files()
		if err != nil {
			http.Error(w, "页面加载失败", http.StatusInternalServerError)
			return
		}
		page, err := fs.ReadFile(assets, "index.html")
		if err != nil || !strings.Contains(string(page), "</head>") {
			http.Error(w, "页面加载失败", http.StatusInternalServerError)
			return
		}
		// token is generated from base64url bytes; inject it only into a same-origin page.
		content := strings.Replace(string(page), "</head>", `<meta name="local-session" content="`+ui.token+`"></head>`, 1)
		_, _ = io.WriteString(w, content)
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/assets/") {
		assets, err := webassets.Files()
		if err != nil {
			http.Error(w, "资源加载失败", http.StatusInternalServerError)
			return
		}
		http.FileServer(http.FS(assets)).ServeHTTP(w, r)
		return
	}
	if r.Method != http.MethodPost || (r.URL.Path != "/api/scan" && r.URL.Path != "/api/browser-tls/start" && r.URL.Path != "/api/browser-tls/result") {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Origin") != "http://"+ui.host || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Local-Scan-Token")), []byte(ui.token)) != 1 || !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		http.Error(w, "本次检测未授权", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/api/browser-tls/start" {
		ui.startBrowserTLS(w, r)
		return
	}
	if r.URL.Path == "/api/browser-tls/result" {
		ui.resultBrowserTLS(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var opts struct {
		Authenticated  bool   `json:"authenticated"`
		TimeoutSeconds int    `json:"timeout_seconds"`
		PublicFallback bool   `json:"public_fallback"`
		Profile        string `json:"profile"`
		ProbeURL       string `json:"probe_url"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&opts) != nil || decoder.Decode(&struct{}{}) != io.EOF || opts.TimeoutSeconds < 1 || opts.TimeoutSeconds > 15 || (opts.Profile != "all" && opts.Profile != "direct" && opts.Profile != "system-proxy") {
		http.Error(w, "检测选项无效", http.StatusBadRequest)
		return
	}
	if opts.ProbeURL != "" {
		u, err := url.Parse(opts.ProbeURL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			http.Error(w, "Probe 地址必须是无凭据的 HTTP(S) 地址", http.StatusBadRequest)
			return
		}
	}
	select {
	case ui.busy <- struct{}{}:
	default:
		http.Error(w, "已有检测正在运行", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(opts.TimeoutSeconds*4+20)*time.Second)
	defer cancel()
	type result struct {
		data []byte
		err  error
	}
	finished := make(chan result, 1)
	go func() {
		defer func() { <-ui.busy }()
		defer func() {
			if recover() != nil {
				finished <- result{err: errors.New("scanner panic")}
			}
		}()
		report := ui.run(ctx, model.ScanOptions{Profile: opts.Profile, TimeoutSeconds: opts.TimeoutSeconds, PublicFallback: opts.PublicFallback, ProbeURL: opts.ProbeURL, Authenticated: opts.Authenticated})
		data, err := redact.JSON(report)
		finished <- result{data: data, err: err}
	}()
	select {
	case out := <-finished:
		if out.err != nil {
			http.Error(w, "报告生成失败", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write(out.data)
	case <-ctx.Done():
		http.Error(w, "本次检测已超时或取消", http.StatusGatewayTimeout)
	}
}

func (ui *localUI) startBrowserTLS(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64)
	var body struct{}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "请求无效", http.StatusBadRequest)
		return
	}
	ui.tlsMu.Lock()
	if ui.tlsCapture != nil {
		ui.tlsMu.Unlock()
		http.Error(w, "本机 TLS 检测正在运行", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	capture, err := probe.StartLocalTLSCapture(ctx)
	if err != nil {
		cancel()
		ui.tlsMu.Unlock()
		http.Error(w, "无法启动本机 TLS 检测", http.StatusInternalServerError)
		return
	}
	ui.tlsCapture, ui.tlsCancel = capture, cancel
	ui.tlsMu.Unlock()
	go func() {
		<-ctx.Done()
		_ = capture.Close()
		ui.tlsMu.Lock()
		if ui.tlsCapture == capture {
			ui.tlsCapture, ui.tlsCancel = nil, nil
		}
		ui.tlsMu.Unlock()
	}()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]string{"address": capture.Addr()})
}

func (ui *localUI) resultBrowserTLS(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64)
	var body struct{}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "请求无效", http.StatusBadRequest)
		return
	}
	ui.tlsMu.Lock()
	capture, cancel := ui.tlsCapture, ui.tlsCancel
	ui.tlsMu.Unlock()
	if capture == nil {
		http.Error(w, "本机 TLS 检测未启动或已超时", http.StatusNotFound)
		return
	}
	type captureResult struct {
		value probe.LocalTLSResult
		err   error
	}
	done := make(chan captureResult, 1)
	go func() { value, err := capture.Wait(); done <- captureResult{value, err} }()
	var out captureResult
	select {
	case out = <-done:
	case <-r.Context().Done():
		out.err = r.Context().Err()
	}
	_ = capture.Close()
	if cancel != nil {
		cancel()
	}
	ui.tlsMu.Lock()
	if ui.tlsCapture == capture {
		ui.tlsCapture, ui.tlsCancel = nil, nil
	}
	ui.tlsMu.Unlock()
	if out.err != nil {
		http.Error(w, "未能观察浏览器到本机的 TLS 指纹", http.StatusGatewayTimeout)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(out.value)
}
