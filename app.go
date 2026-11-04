package main

import (
	"context"
	"fmt"
	"html"
	"os"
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

func (a *App) ExportJSON(report model.Report) (string, error) {
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{Title: "导出脱敏 JSON 报告", DefaultFilename: "claude-environment-report.json", Filters: []runtime.FileFilter{{DisplayName: "JSON 报告", Pattern: "*.json"}}})
	if err != nil || path == "" {
		return path, err
	}
	b, err := redact.JSON(report)
	if err != nil {
		return "", err
	}
	return path, os.WriteFile(path, b, 0600)
}

func (a *App) ExportHTML(report model.Report) (string, error) {
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{Title: "导出网页报告", DefaultFilename: "claude-environment-report.html", Filters: []runtime.FileFilter{{DisplayName: "网页报告", Pattern: "*.html"}}})
	if err != nil || path == "" {
		return path, err
	}
	b, err := redact.JSON(report)
	if err != nil {
		return "", err
	}
	doc := "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Claude 环境检查报告</title><style>body{font:15px system-ui;max-width:980px;margin:auto;padding:40px;background:#0b1020;color:#e7ecf7}pre{white-space:pre-wrap;word-break:break-word}</style></head><body><h1>Claude 环境检查 <small>非官方工具</small></h1><p>本次检测覆盖率：" +
		fmt.Sprint(report.Coverage) + "%</p><p>旧版 JSON 中的自定义评分不是概率，不代表平台风控结果或账号安全。分享前请检查报告中的信息。</p><h2>脱敏后的原始报告</h2><pre>" +
		html.EscapeString(string(b)) + "</pre></body></html>"
	return path, os.WriteFile(path, []byte(doc), 0600)
}
func (a *App) OpenURL(raw string) error {
	if !strings.HasPrefix(raw, "https://") {
		return fmt.Errorf("only HTTPS links are allowed")
	}
	runtime.BrowserOpenURL(a.ctx, raw)
	return nil
}
