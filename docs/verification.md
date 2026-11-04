# 更新后验证指南

## 验证范围

本项目检查工具进程可观察的网络和配置，不掌握 Anthropic 内部规则；不同进程、浏览器和 Claude Desktop 的实际网络路径可能不同。覆盖率表示本次完成检查的比例，不是账号安全或成功概率。旧版 JSON 中两个评分字段仅为兼容保留，不应据此做账号或地区判断。

检测可能访问 Anthropic 和第三方服务并暴露请求出口 IP；导出报告也可能含网络和系统信息。不要向他人提供密钥、代理密码或未检查的报告。

## 本地检查

在 Windows 项目根目录安装 Go 1.26.10 或更新的受支持版本（项目最低要求见 `go.mod`）以及 Node.js 后执行：

```powershell
go test ./...
go vet ./...
Push-Location frontend
npm ci
npm run build
Pop-Location
Push-Location web
npm ci
npm run build
Pop-Location
.\scripts\build-windows.ps1
```

双击 `build\bin\ClaudeEnvironmentCheck.exe`，完成一次扫描并分别导出 JSON 和 HTML；检查未知、失败项的说明以及报告内容。也可运行：

```powershell
.\build\bin\claude-env-check.exe version
.\build\bin\claude-env-check.exe scan --no-public-fallback --json report.json
```

`--no-public-fallback` 仅关闭程序所定义的公网 IP/DoH 备用服务，并非完全离线模式。API Key 和 `claude doctor` 检测均需明确主动启用；不必提供密钥即可验证基本诊断。

## 结果判读

- 对照[官方网络配置](https://code.claude.com/docs/en/network-config)检查代理变量和证书；该页面注明 Claude Code 不支持 SOCKS 代理，并描述不同运行环境的配置来源。
- 按[官方 API 错误说明](https://platform.claude.com/docs/en/api/errors)分别排查认证、权限、限流与服务错误；网页跨域限制、超时或某个状态码都不能单独证明账号被风控。
- 所在地和服务可用性以[官方支持地区](https://support.claude.com/en/articles/8461763-where-can-i-access-claude)及当前实际情况为准；需要纠正误判时参照[官方申诉说明](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals)。
- 本地构建和自动化测试通过，只能证明被测试的功能；真实账号、真实网络和桌面交互需要在目标环境另行验证。
