# 检测项与第一手参考

2026-11-30 检索公开 GitHub 仓库、源码和维护者文档。Windows 桌面和本机网页共用 Go 扫描器。界面中的参考目录可以按检测项检索。

| 检索词 | 参考 | 在工具中的用途 |
| --- | --- | --- |
| blackbox_exporter httptrace TLS expiry | [Prometheus HTTP 探测](https://github.com/prometheus/blackbox_exporter/blob/master/prober/http.go) | 记录 DNS、连接、TLS、首字节计时和证书到期日 |
| probe-cli step by step network observations | [OONI 观测设计](https://github.com/ooni/probe-cli/blob/master/docs/design/dd-003-step-by-step.md) | 各阶段独立保留结果，区分路径和地址族 |
| WinHTTP PAC WPAD proxy resolver | [Microsoft 系统代理解析](https://github.com/microsoft/os-proxy-resolver) | 区分静态设置、自动发现与逐目标解析 |
| go-get-proxied WinHTTP | [Rapid7 WinHTTP 封装](https://github.com/rapid7/go-get-proxied/blob/master/winhttp/winhttp.go) | 参考 Windows 当前用户设置的读取方式 |
| anthropic-sdk-go error Retry-After | [Anthropic Go SDK](https://github.com/anthropics/anthropic-sdk-go) | 识别结构化错误，保留重试信息 |
| HAR sanitizer credentials query | [Google HAR Sanitizer](https://github.com/google/har-sanitizer) | 将凭据、查询参数和标识符纳入导出脱敏测试 |

[官方 API 错误说明](https://platform.claude.com/docs/en/api/errors)用于解释服务响应。[官方警告与复核说明](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals)用于用户导入的明确停用或暂停通知。地区、时区、账号登录状态和网络响应分别陈述。
