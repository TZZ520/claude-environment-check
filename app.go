package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"strings"

	"claude-environment-check/internal/model"
	"claude-environment-check/internal/redact"
	"claude-environment-check/internal/scanner"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type App struct {
	ctx     context.Context
	scanner *scanner.Scanner
}

func NewApp() *App                         { return &App{scanner: scanner.New()} }
func (a *App) startup(ctx context.Context) { a.ctx = ctx; appendStartupLog("wails-startup") }
func (a *App) LogFrontendError(message string) {
	appendStartupLog("frontend-error: " + redact.Text(message))
}
func (a *App) Version() map[string]string {
	return map[string]string{"tool": model.ToolVersion, "schema": model.SchemaVersion, "rules": model.RulesVersion}
}
func (a *App) Scan(opts model.ScanOptions) model.Report { return a.scanner.Scan(a.ctx, opts) }

// 桌面使用系统文件选择器，使 WebView2 在关闭对话框后能正常恢复焦点。
func (a *App) OpenShare() (string, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "打开本地诊断报告", Filters: []runtime.FileFilter{{DisplayName: "诊断报告（JSON / HTML）", Pattern: "*.json;*.html"}}})
	if err != nil || path == "" {
		return "", err
	}
	return readShareFile(path)
}

const maxShareBytes = 2 << 20

func readShareFile(path string) (string, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".json" && ext != ".html" {
		return "", fmt.Errorf("请选择 JSON 或 HTML 报告")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("无法读取选定的报告文件")
	}
	if info.Size() > maxShareBytes {
		return "", fmt.Errorf("报告超过 2 MiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("无法打开选定的报告文件")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxShareBytes+1))
	if err != nil {
		return "", fmt.Errorf("读取报告失败")
	}
	if len(data) > maxShareBytes {
		return "", fmt.Errorf("报告超过 2 MiB")
	}
	if len(data) == 0 {
		return "", fmt.Errorf("报告文件为空")
	}
	return string(data), nil
}

func (a *App) SaveShare(format string, content string) (string, error) {
	if format != "json" && format != "html" {
		return "", fmt.Errorf("不支持的报告格式")
	}
	if len(content) == 0 || len(content) > maxShareBytes {
		return "", fmt.Errorf("报告必须在 2 MiB 以内")
	}
	if format == "json" && !json.Valid([]byte(content)) {
		return "", fmt.Errorf("JSON 格式无效")
	}
	ext := "." + format
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{Title: "保存脱敏报告", DefaultFilename: "claude-environment-report" + ext, Filters: []runtime.FileFilter{{DisplayName: strings.ToUpper(format) + " 报告", Pattern: "*" + ext}}})
	if err != nil || path == "" {
		return path, err
	}
	if filepath.Ext(path) == "" {
		path += ext
	}
	if !strings.EqualFold(filepath.Ext(path), ext) {
		return "", fmt.Errorf("文件扩展名应为 %s", ext)
	}
	return path, os.WriteFile(path, []byte(content), 0600)
}

func (a *App) ExportJSON(report model.Report) (string, error) {
	data, err := redact.ShareJSON(report)
	if err != nil {
		return "", err
	}
	return a.SaveShare("json", string(data))
}
func (a *App) ExportHTML(report model.Report) (string, error) {
	data, err := redact.ShareJSON(report)
	if err != nil {
		return "", err
	}
	doc := "<!doctype html><html lang=zh-CN><meta charset=utf-8><title>环境诊断报告</title><h1>环境诊断报告</h1><pre>" + html.EscapeString(string(data)) + "</pre></html>"
	return a.SaveShare("html", doc)
}
func (a *App) OpenURL(raw string) error {
	if !strings.HasPrefix(raw, "https://") {
		return fmt.Errorf("only HTTPS links are allowed")
	}
	runtime.BrowserOpenURL(a.ctx, raw)
	return nil
}
