package scanner

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

// Windows user-level proxy configuration. Do not serialize raw server strings:
// 代理地址和 PAC URL 可能含有凭据。
type systemProxyConfig struct {
	Enabled       bool
	Server        string
	Bypass        string
	PACConfigured bool
	PACURL        string
	AutoDetect    bool
}

func manualSystemProxy(cfg systemProxyConfig) (func(*http.Request) (*url.URL, error), error) {
	if cfg.PACConfigured {
		return nil, errors.New("PAC configured; automatic proxy selection was not evaluated")
	}
	if !cfg.Enabled {
		return func(*http.Request) (*url.URL, error) { return nil, nil }, nil
	}
	servers := map[string]*url.URL{}
	for _, item := range strings.Split(cfg.Server, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		scheme, raw, hasScheme := strings.Cut(item, "=")
		if !hasScheme {
			raw, scheme = item, "all"
		}
		scheme = strings.ToLower(strings.TrimSpace(scheme))
		raw = strings.TrimSpace(raw)
		if scheme != "all" && scheme != "http" && scheme != "https" {
			continue
		}
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, errors.New("unsupported manual system proxy")
		}
		servers[scheme] = u
	}
	if len(servers) == 0 {
		return nil, errors.New("no supported HTTP(S) manual system proxy")
	}
	return func(req *http.Request) (*url.URL, error) {
		host := strings.ToLower(req.URL.Hostname())
		port := req.URL.Port()
		if port == "" {
			if req.URL.Scheme == "https" || req.URL.Scheme == "wss" {
				port = "443"
			} else if req.URL.Scheme == "http" || req.URL.Scheme == "ws" {
				port = "80"
			}
		}
		if isSystemBypass(host, port, cfg.Bypass) {
			return nil, nil
		}
		scheme := strings.ToLower(req.URL.Scheme)
		if scheme == "wss" {
			scheme = "https"
		}
		if scheme == "ws" {
			scheme = "http"
		}
		if proxy := servers[scheme]; proxy != nil {
			return proxy, nil
		}
		return servers["all"], nil
	}, nil
}

func isSystemBypass(host, port, configured string) bool {
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() || host == "localhost" {
		return true
	}
	for _, rule := range strings.Split(configured, ";") {
		rule = strings.ToLower(strings.TrimSpace(rule))
		if rule == "" {
			continue
		}
		if rule == "<local>" {
			if ip == nil && !strings.Contains(host, ".") {
				return true
			}
			continue
		}
		if prefix, err := netip.ParsePrefix(rule); err == nil {
			if addr, e := netip.ParseAddr(host); e == nil && prefix.Contains(addr.Unmap()) {
				return true
			}
			continue
		}
		candidate := host
		if strings.Contains(rule, ":") && port != "" {
			candidate = net.JoinHostPort(host, port)
			if !strings.Contains(host, ":") {
				candidate = host + ":" + port
			}
		}
		if matched, _ := path.Match(rule, candidate); matched {
			return true
		}
	}
	return false
}

// 每次扫描按完整目标缓存系统的选择。同一目标的并发请求共享一次操作。
func systemProxyResolver(cfg systemProxyConfig) func(*http.Request) (*url.URL, error) {
	if !cfg.PACConfigured && !cfg.AutoDetect {
		fn, err := manualSystemProxy(cfg)
		if err != nil {
			return func(*http.Request) (*url.URL, error) { return nil, err }
		}
		return fn
	}
	return automaticProxyResolver(cfg, resolveNativeProxy)
}

type nativeProxyResult struct {
	u    *url.URL
	err  error
	done chan struct{}
}

var nativeProxySlots = make(chan struct{}, 8)

func automaticProxyResolver(cfg systemProxyConfig, resolve func(systemProxyConfig, *http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	var mu sync.Mutex
	cache := map[string]*nativeProxyResult{}
	return func(req *http.Request) (*url.URL, error) {
		safe := *req.URL
		safe.User = nil
		safe.Fragment = ""
		switch safe.Scheme {
		case "ws":
			safe.Scheme = "http"
		case "wss":
			safe.Scheme = "https"
		}
		normalized := req.Clone(context.Background())
		normalized.URL = &safe
		key := safe.String()
		ctx, cancel := context.WithTimeout(req.Context(), 4*time.Second)
		defer cancel()
		mu.Lock()
		result, found := cache[key]
		if !found {
			result = &nativeProxyResult{done: make(chan struct{})}
			cache[key] = result
			go func() {
				defer close(result.done)
				// WinHTTP 是同步调用。限制仍在系统中运行的请求数，超时后释放等待者。
				timer := time.NewTimer(4 * time.Second)
				defer timer.Stop()
				select {
				case nativeProxySlots <- struct{}{}:
					defer func() { <-nativeProxySlots }()
				case <-timer.C:
					result.err = errors.New("WinHTTP proxy resolution timed out")
					return
				}
				result.u, result.err = resolve(cfg, normalized)
			}()
		}
		mu.Unlock()
		select {
		case <-result.done:
			return result.u, result.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
