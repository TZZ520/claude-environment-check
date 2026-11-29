//go:build windows

package scanner

import (
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"unsafe"
)

var winHTTP = windows.NewLazySystemDLL("winhttp.dll")
var getUserConfig = winHTTP.NewProc("WinHttpGetIEProxyConfigForCurrentUser")
var openWinHTTP = winHTTP.NewProc("WinHttpOpen")
var setTimeouts = winHTTP.NewProc("WinHttpSetTimeouts")
var getProxyForURL = winHTTP.NewProc("WinHttpGetProxyForUrl")
var closeWinHTTP = winHTTP.NewProc("WinHttpCloseHandle")
var globalFree = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")

type winUserProxy struct {
	AutoDetect    int32
	AutoConfigURL *uint16
	Proxy         *uint16
	Bypass        *uint16
}

func takeWinHTTPString(p *uint16) string {
	if p == nil {
		return ""
	}
	defer globalFree.Call(uintptr(unsafe.Pointer(p)))
	return windows.UTF16PtrToString(p)
}
func readSystemProxy() (systemProxyConfig, error) {
	var raw winUserProxy
	ok, _, e := getUserConfig.Call(uintptr(unsafe.Pointer(&raw)))
	if ok == 0 {
		return systemProxyConfig{}, fmt.Errorf("WinHTTP user configuration: %w", e)
	}
	pac := takeWinHTTPString(raw.AutoConfigURL)
	proxy := takeWinHTTPString(raw.Proxy)
	bypass := takeWinHTTPString(raw.Bypass)
	return systemProxyConfig{Enabled: proxy != "", Server: proxy, Bypass: bypass, PACConfigured: pac != "", PACURL: pac, AutoDetect: raw.AutoDetect != 0}, nil
}

type winAutoOptions struct {
	Flags         uint32
	DetectFlags   uint32
	Config        *uint16
	Reserved      unsafe.Pointer
	ReservedFlags uint32
	AutoLogon     int32
}
type winProxyInfo struct {
	Access uint32
	Proxy  *uint16
	Bypass *uint16
}

func resolveNativeProxy(cfg systemProxyConfig, req *http.Request) (*url.URL, error) {
	target, err := windows.UTF16PtrFromString(req.URL.String())
	if err != nil {
		return nil, errors.New("invalid proxy target")
	}
	handle, _, e := openWinHTTP.Call(0, 1, 0, 0, 0) // WINHTTP_ACCESS_TYPE_NO_PROXY
	if handle == 0 {
		return nil, fmt.Errorf("WinHttpOpen: %w", e)
	}
	defer closeWinHTTP.Call(handle)
	setTimeouts.Call(handle, 2500, 2500, 2500, 2500)
	var options winAutoOptions
	if cfg.AutoDetect {
		options.Flags = 1
		options.DetectFlags = 3
	} // DHCP + DNS-A
	if cfg.PACURL != "" {
		options.Flags |= 2
		options.Config, err = windows.UTF16PtrFromString(cfg.PACURL)
		if err != nil {
			return nil, errors.New("invalid PAC URL")
		}
	}
	var info winProxyInfo
	ok, _, e := getProxyForURL.Call(handle, uintptr(unsafe.Pointer(target)), uintptr(unsafe.Pointer(&options)), uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(target)
	runtime.KeepAlive(options)
	if ok == 0 {
		return nil, fmt.Errorf("WinHTTP 自动代理解析失败: %w", e)
	}
	proxy := takeWinHTTPString(info.Proxy)
	bypass := takeWinHTTPString(info.Bypass)
	switch info.Access {
	case 1:
		return nil, nil // WINHTTP_ACCESS_TYPE_NO_PROXY
	case 3:
		// WinHTTP 可能返回多个候选。不能保证 Go 与 Windows 的故障转移相同。
		// 对无法精确表达的代理列表保留错误，避免选错路径。
		if strings.ContainsAny(proxy, "; \t,") {
			return nil, errors.New("WinHTTP 返回了多个代理或不支持的结果")
		}
		selectProxy, err := manualSystemProxy(systemProxyConfig{Enabled: true, Server: proxy, Bypass: bypass})
		if err != nil {
			return nil, err
		}
		return selectProxy(req)
	default:
		return nil, errors.New("WinHTTP 返回了无法识别的代理类型")
	}
}
