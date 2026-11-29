//go:build !windows

package scanner

import (
	"errors"
	"net/http"
	"net/url"
)

func readSystemProxy() (systemProxyConfig, error) {
	return systemProxyConfig{}, errors.New("Windows user proxy settings unavailable on this platform")
}

func resolveNativeProxy(systemProxyConfig, *http.Request) (*url.URL, error) {
	return nil, errors.New("WinHTTP unavailable")
}
