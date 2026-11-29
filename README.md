# Claude Environment Check（非官方）中文环境检测工具

> 默认中文说明。English version: [README.en.md](docs/README.en.md)

**Claude Environment Check** 是面向 **Claude Code / Anthropic** 的非官方环境诊断工具，用于检查本地网络、代理、DNS、TLS、WebSocket 和客户端配置等可观测信息，帮助排查连接问题。

本项目有三个入口：

- **PC 本地端 / Windows 桌面端**：检测能力更完整，适合认真排查电脑本机环境。
- **本机网页端**：主动启动本地程序后，在浏览器访问本机页面并调用本机检测核心；无需另租服务器。
- **独立网页版**：打开网址即可检测，适合快速自测浏览器和当前网络出口，但权限有限。

> 说明：本项目不声称掌握 Anthropic 内部风控算法，只展示可观测事实和保守启发式判断。它不是绕过工具，不提供违规规避教程。

Anthropic 使用 IP 和其他信号推断国家或地区；这些安全和反滥用检查不能通过本工具关闭。能连接服务、某种 IP 类型或本工具的分数，都不能证明账号安全、所在地符合要求或不会触发审核。Claude 的地区政策以[官方支持地区列表](https://support.claude.com/en/articles/8461763-where-can-i-access-claude)为准，误判可参照[官方申诉说明](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals)。

---

## 0.3.2 本地版

完整解压本地验收包后，双击 **启动本机网页检测.cmd**，或打开 **build/bin/ClaudeEnvironmentCheck.exe**。首页顶部查看检测状态，点击开始后可按路径展开 DNS、TCP、TLS 和服务响应，或粘贴一次已发生的报错。两个入口均提供参考目录、报告回读和脱敏导出。新版还会检查企业 CA 与客户端证书配置，可按需查询 Claude 官方组件状态，并能识别已发生的流式错误与有明确证据的额度限制。各项的运行入口、依据及适用范围见[公开检测覆盖清单](docs/diagnostic-coverage.md)。

## 立即使用

### 1. 下载 PC / Windows 本地端

请到 GitHub Releases 下载 Windows 压缩包：

[查看 Windows / PC 发行包](https://github.com/TZZ520/claude-environment-check/releases/latest)

注意：发行包版本可能落后于 `main` 源码，请先核对 Releases 页面中的版本号。

下载后解压，运行：

~~~text
build/bin/ClaudeEnvironmentCheck.exe
~~~

压缩包里同时包含命令行工具：

~~~text
build/bin/claude-env-check.exe
build/bin/probe-server.exe
~~~

### 2. 打开网页版检测

网页版地址：

[https://tzz520.github.io/claude-environment-check/](https://tzz520.github.io/claude-environment-check/)

网页版不需要安装软件，但它是独立的静态页面，**不会自动启动或连接本机程序**。它只能观察浏览器允许访问的信息；本机系统代理、PAC、DNS 配置、证书库和 Claude Code 安装状态需要桌面端检测。公网 Probe 未配置时，依赖 Probe 的 DNS、TLS 和 WebSocket 出口观测无法进行，详情见[网页版说明](docs/web-version.md)。

如需使用浏览器查看本机检测结果，请在 Windows 发行包中运行 `启动本机网页检测.cmd`；程序会在本机回环地址启动检测服务并打开浏览器。关闭启动窗口可停止服务。该功能不会把本机服务发布到互联网，也不能代替公网 DNS 或 TLS 观测。

---

## 这个工具适合谁？

如果你搜索或遇到这些问题，本项目可能适合你：

- Claude Code 中国大陆能不能用？
- Claude Code 连不上、黑屏、卡住、请求失败怎么办？
- Anthropic / Claude Code 是否识别中国地区？
- 本机代理设置是否与 Claude Code 的网络配置兼容？
- 当前 DNS 和公网出口有哪些可观察线索？
- 第三方服务如何分类当前公网 IP（结果仅供参考）？
- 本机和浏览器报告了哪些时区、语言和区域信息？
- Anthropic API 是否能正常连接？
- 哪些检查已完成，哪些结果仍未知？

---

## 核心功能

### PC 本地端可检测

- 电脑系统、架构、时区、语言、区域格式、代码页。
- 系统 DNS、常见中国大陆 DNS 信号、DNS 泄漏迹象。
- 代理环境变量、系统代理痕迹，并自动脱敏账号密码。
- 公网出口 IP、国家/地区、ASN、运营商组织。
- Anthropic / Claude API 端点连通性。
- TLS 证书、ALPN、加密套件、诊断指纹。
- WebSocket 连接能力。
- Claude Code 是否安装及版本信息。
- 可选 API Key 认证检测：只在用户主动提供时运行，不保存密钥。

### 网页版可检测

- 浏览器语言、时区、UTC 偏移、日期/数字格式、平台信息。
- 浏览器对 Anthropic 端点发起请求；不透明响应不能证明 HTTP 状态或账号可用。
- 当前公网出口 IP。
- 在有可用 Probe 时观察 WebSocket 出口信息。
- 浏览器连接 Probe 时的 TLS / JA3 观测。
- 通过一次性 DNS token 观察 DNS 解析器出口。
- IP 类型：第三方服务提供的参考分类，可能不准确或未知；不代表平台实际的风控判断。

---

## 报告读法

0.3.0 按观测展示结果。系统语言、时区和代码页作为设备配置显示；旧 JSON 可在报告入口打开。部分子请求超时时，展开对应检查查看具体路径和原因。

---

## 隐私与安全承诺

本工具是诊断工具，不是代理、隧道、注入器、抓包器或流量劫持器。

它不会：

- 窃取 API Key。
- 把 API Key 写入磁盘。
- 把 API Key 发送到自建 Probe。
- 读取你的私人本地文件。
- 修改你的代理、DNS、证书库、hosts 或系统网络设置。
- 劫持、重定向、中间人拦截你的网络流量。
- 未经用户操作安装后台服务。

导出的报告可能包含公网 IP、国家/ASN、浏览器语言、时区和网络诊断证据。分享前请自行检查。

部分检测会连接 Anthropic、第三方 IP/DNS/WebSocket 服务或用户配置的 Probe，相关服务可观察到请求的网络来源。运行前请阅读 [PRIVACY.md](PRIVACY.md)，对外分享报告前检查敏感信息。

## 资料与排查依据

官方资料核查日期：2026-11-05；平台文档和政策可能变动，使用时以原文为准。

- [位置数据与安全检查](https://privacy.claude.com/en/articles/11186740-does-claude-use-my-location)：平台使用 IP 和其他信号估计国家或地区，并进行安全检查。
- [Claude Code 网络配置](https://code.claude.com/docs/en/network-config)：查看 HTTPS_PROXY、HTTP_PROXY、NO_PROXY 和企业证书配置，以及当前支持范围。
- [Claude API 错误](https://platform.claude.com/docs/en/api/errors)：认证、权限、限流和服务错误应分别排查，HTTP 状态码本身不能证明账号遭到风控。
- [Claude Code 数据使用](https://code.claude.com/docs/en/data-usage)：遥测选项和平台安全检查是不同事项，关闭非必要流量可能影响部分功能。

可执行的验证步骤和证据边界见 [验证说明](docs/verification.md)。

---

## 搜索关键词

Claude Code 环境检测、Claude Code 诊断工具、Claude Code 中国检测、Claude Code 中国大陆检测、Claude Code 地区限制检测、Claude Code 是否能用、Claude Code 连不上排查、Claude Code 网络环境评分、Claude Code 顺利使用检测、Claude Code 防封环境自检、Claude Code 账号风险环境检测、Claude Code 大陆环境暴露检测、Claude Code 代理检测、Claude Code VPN 检测、Claude Code 节点质量检测、Claude Code 住宅 IP 检测、Claude Code 静态住宅 IP 检测、Claude Code 机房 IP 风险检测、Claude Code 公共云 IP 风险检测、Claude Code 共享代理风险检测、Claude Code DNS 泄漏检测、Claude Code DNS 污染检测、Claude Code TLS 指纹检测、Claude Code JA3 指纹检测、Claude Code WebSocket 检测、Claude Code API 可达性检测、Claude Code 时区语言检测、Claude Code 电脑环境检测、Claude Code 浏览器环境检测、Claude Code 网页版检测、Claude Code Windows 检测工具、Claude Code 桌面端检测工具、Anthropic 地区检测、Anthropic 中国地区检测、Anthropic 访问测试、Anthropic API 可达性检测、Anthropic 网络诊断、Anthropic 地区暴露风险、AI CLI 网络诊断、AI 编程工具网络检测、AI 代码助手网络检测、中国大陆用户环境检测、中国用户 Claude 使用环境自检、代理质量检测、VPN 质量检测、DNS 解析器泄漏、DNS 出口检测、TLS 证书检测、浏览器 JA3 指纹、跨平台 Claude 检测工具、GitHub Pages 在线检测工具。

---

## 项目结构

~~~text
frontend/        Wails 桌面端 UI
web/             独立网页版
internal/        Go 检测核心、评分、规则、Probe Server
cmd/             CLI 与 Probe Server 入口
docs/            文档
packaging/       打包模板
.github/         CI、Release、GitHub Pages 工作流
~~~

---

## 当前状态

- Windows / PC 本地端：可用。
- CLI：可用。
- 独立网页版：可用。
- Probe Server：可用。
- Android 端：计划中，暂未实现。

---

## 免责声明

这是非官方社区诊断项目，与 Anthropic 无关。本项目不绕过访问控制，不提供规避限制教程，也不保证账号安全。请遵守 Anthropic 官方条款、支持地区政策和适用法律。
