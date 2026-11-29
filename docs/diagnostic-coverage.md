# Claude Code 检测覆盖与来源

核验日期为 2026-11-30。本版在 GitHub 做了 7 组公开仓库检索和 2 组公开议题检索，并逐项对照 Anthropic 的产品文档。检索有明确的关键词、排序和抽样上限。GitHub 上的相关项目仍可能遗漏，同一故障也可能有其他实现。

## 从哪个入口看

- **桌面软件、本机网页**共用 Go 扫描器。点击扫描后，打开单项查看实际目标、所选路径、到达的阶段和错误。Claude Code 若从另一个终端或应用启动，可能继承不同的代理、证书和登录配置。公开网页的扫描在浏览器内运行。[本机扫描器](../internal/scanner/scanner.go) · [公开网页扫描器](../web/src/browserScan.ts)
- **三个图形入口**共用报错导入、参考目录和官方组件状态查询。在报告中查看本机扫描结果，在独立的「官方服务状态」区点击查询，按官方更新时间与故障发生时间对照。导入实际报错时，只保留识别出的诊断字段。[共享工作区](../frontend/src/diagnostics/Workspace.tsx) · [官方状态解析](../frontend/src/diagnostics/serviceStatus.ts) · [导入与分享](../frontend/src/diagnostics/report.ts)
- **命令行**可运行相同的 Go 扫描器，用 `scan --doctor` 启用 CLI 自带的安装检查。图形界面的报错粘贴与状态页查询在共享工作区内操作。[命令行入口](../cmd/claude-env-check/main.go)

## 检测项、结果和解释范围

| 检测项 | 入口与实现 | 可以确认的事实 |
| --- | --- | --- |
| 实际访问目标与代理 | 既有，本机扫描 | 显示本次请求目标和进程可见的自定义 API 来源，分别测试直连、环境代理和可用的 Windows 系统代理。系统配置和按目标解析的 PAC 结果分开。超时保留在该路径。自定义 API 地址仅供对照，主动鉴权发往固定的官方接口。[扫描器](../internal/scanner/scanner.go) · [Windows 逐目标代理](../internal/scanner/system_proxy_windows.go) |
| DNS、TCP、TLS、首字节 | 既有，本机扫描 | 对 `api.anthropic.com` 分列系统 DNS 和经所选路径访问的 Cloudflare、Google、Quad9 DoH 应答，同时区分 A 与 AAAA。端点保留各连接阶段、错误和可观测的证书有效期。代理内部使用的解析器在本机不可见。AAAA 应答只能确认有地址记录。[DNS 矩阵](../internal/scanner/dns_matrix.go) · [连接观测](../internal/scanner/endpoint_observation.go) |
| WebSocket 与出口 | 既有，本机扫描。公开网页按浏览器能力检查 | 按目标记录自建 Probe 或公共回显服务的握手。回环 Probe 观察到的连接来自本机。查询外部服务时，报告注明是哪家服务看到该出口。要观察公网 DNS 递归出口，需可接收相应查询的外部权威 DNS 观察点。[本机扫描](../internal/scanner/scanner.go) · [网页扫描](../web/src/browserScan.ts) |
| 安装、登录、API 权限 | 既有，本机扫描 | 发现命令、读取版本并查询 `claude auth status --json`。单列 `/v1/models` 无密钥请求和用户启用的密钥检查。无密钥请求收到 401 表示收到了接口响应。当前 CLI 登录成功也不能证明某模型有调用权限。[扫描器](../internal/scanner/scanner.go) · [身份验证](https://code.claude.com/docs/en/authentication) · [安装与登录排错](https://code.claude.com/docs/en/troubleshoot-install) |
| 企业附加 CA、mTLS | **0.3.1 新增**，本机扫描 | 核对当前进程的额外 CA、客户端证书和私钥配置是否完整。检查可安全读取的证书文件、PEM 格式与有效期。私钥仅检查文件元数据。证书与私钥是否匹配、Claude Code 是否实际加载该证书、其目标是否接受凭据，仍需对应客户端与服务端的握手证据。[本机实现](../internal/scanner/official_certs.go) · [官方企业网络配置](https://code.claude.com/docs/en/network-config) |
| 官方错误与重试 | **0.3.1 扩充**，本机接口响应和三个图形入口的本地导入 | 分开记录 HTTP 状态、官方错误类型、明示的用途或额度原因及重试提示。403 须结合权限信息。429 的细分需要错误正文或已知 `error.details.error_code`，欠缺时保留原因待确认。429 不一定有 `Retry-After`。529 表示暂时过载。451 保留所见 HTTP 状态，具体原因需回复方证据。[端点解释](../internal/scanner/endpoint_observation.go) · [官方错误](https://platform.claude.com/docs/en/api/errors) · [官方限流与消费额度](https://platform.claude.com/docs/en/api/rate-limits) |
| 流中错误与单次拒答 | **0.3.1 新增**，已有报错或消息的本地导入 | SSE 在初始 HTTP 200 后仍可出现 `event: error`。分别保留可观测的 HTTP 状态和事件类型。Messages JSON 中的 `type: message` 与 `stop_reason: refusal` 可确认该次响应拒答，无需发起模型请求。只保留已识别字段。[导入实现](../frontend/src/diagnostics/report.ts) · [官方流中错误](https://platform.claude.com/docs/en/build-with-claude/streaming) · [官方拒答字段](https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback) |
| Claude Code、Claude API、claude.ai 组件状态 | **0.3.1 新增**，三个图形入口，点击查询 | 从官方状态摘要读取三个组件和页面更新时间。状态页提供全局运行背景，未收录的组件或状态显示未知。个人请求的失败原因仍需查看该请求的响应。[查询实现](../frontend/src/diagnostics/serviceStatus.ts) · [官方状态页](https://status.claude.com/) · [官方 JSON 摘要](https://status.claude.com/api/v2/summary.json) |
| 停用通知、组织暂停与复核 | 既有，本地导入与官方人工复核 | 导入明确通知后显示其来源及复核入口。工具无法核实粘贴文字的真实性。个人账号通过官方页面使用该账号登录并申诉。组织暂停时，在受影响组织旁选择 `Request a review`。处置状态和原因以平台通知、组织页面或复核结果为准。[官方警告与申诉说明](https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals) |
| 本地工具权限、地区及政策 | 参考目录，人工核对 | 某工具无法执行时，到发生故障的会话用 `/permissions` 查看权限。服务支持地区按本人实际情况对照官方清单。使用政策列出可能采取的措施。语言、时区、单个 IP 和技术错误都不足以推算个人封禁概率。[工具权限](https://code.claude.com/docs/en/permissions) · [可用地区](https://support.claude.com/en/articles/8461763-where-can-i-access-claude) · [使用政策](https://www.anthropic.com/legal/aup) |

如果扫描器通过而同一台机器上的 Claude Code 仍失败，在发生问题的交互会话中打开 `/status`。官方说明该页可以显示活动代理，成功加载 mTLS 文件后才会出现对应行。额外 CA 一栏仅显示配置路径，其加载结果需要对照该会话的诊断日志。订阅用量则可在该会话用 `/usage` 查看。[官方企业网络配置](https://code.claude.com/docs/en/network-config) · [内置命令说明](https://code.claude.com/docs/en/commands)

实际运行、固定样本和仍待外部验证的项目，应以该发行包附带的验收记录为准。排查安装失败、性能问题或特定操作挂起时，可以从官方故障索引转到对应页面。[Claude Code 排错索引](https://code.claude.com/docs/en/troubleshooting)

## GitHub 检索记录

2026-11-30 使用 GitHub REST Search API。仓库查询统一附加 `is:public`，按星标降序取前 5 项。议题限定官方公开仓库，按评论数降序取前 5 项。下表记录 API 返回的 `total_count`。本次 9 组的 `incomplete_results` 均为 `false`。共取得 32 条仓库结果和 10 条议题结果作为初筛样本，含重叠。未逐条审阅全部命中源码。排序仅用于限定抽样范围，不能衡量方案准确性。数字与排名会随索引更新。

| 类型 | 查询字符串（仓库行另附 `is:public`） | 命中数 | 样本与取舍 |
| --- | --- | ---: | --- |
| 仓库 | `"claude code" diagnostics in:name,description fork:false archived:false` | 398 | 命中 IDE、MCP 和其他工具。例如 [vscode-mcp](https://github.com/tjx666/vscode-mcp) 面向编辑器集成，未采用为 Claude 网络诊断依据。 |
| 仓库 | `httpstat in:name language:Go fork:false archived:false` | 47 | 对照 [httpstat 的计时回调](https://github.com/davecheney/httpstat/blob/master/main.go)。[go-httpstat](https://github.com/tcnksm/go-httpstat) 属同类方案，项目已有 `httptrace` 实现。 |
| 仓库 | `WinHTTP proxy in:readme language:Go stars:>50 fork:false archived:false` | 6 | [Rapid7 的 WinHTTP 实现](https://github.com/rapid7/go-get-proxied/blob/master/winhttp/winhttp.go) 与读取用户代理设置相关，已收录。仅在 README 提及代理的其他用途未采用。 |
| 仓库 | `org:anthropics sdk in:name archived:false` | 11 | [官方 Python SDK](https://github.com/anthropics/anthropic-sdk-python/blob/main/src/anthropic/_streaming.py) 有显式 SSE error 分支。Agent SDK 演示项目不作为 HTTP 错误规范。 |
| 仓库 | `DNS over HTTPS in:description language:Go stars:>300 fork:false archived:false` | 3 | [m13253/dns-over-https](https://github.com/m13253/dns-over-https) 包含客户端和服务端，部署转发器超出本机只读检测范围。项目继续用 [miekg/dns](https://github.com/miekg/dns/blob/master/msg.go) 编解码单次测量。 |
| 仓库 | `websocket in:name language:Go stars:>1000 fork:false archived:false` | 4 | [gorilla/websocket](https://github.com/gorilla/websocket/blob/main/client.go) 对应项目已有的客户端握手依赖。[websocketd](https://github.com/joewalnes/websocketd) 是服务端工具，未引入。 |
| 仓库 | `HAR sanitizer in:description fork:false archived:false` | 39 | [har-sanitizer](https://github.com/jfromaniello/har-sanitizer) 等候选用于 HAR 日志。项目仅导出诊断字段，继续采用既有的允许字段清单和脱敏测试。[本地分享实现](../internal/redact/share.go) |
| 议题 | `repo:anthropics/claude-code is:issue "certificate"` | 678 | 广泛命中正文和讨论。排首位的 [#826](https://github.com/anthropics/claude-code/issues/826) 标题涉及控制台滚动，故改用标题条件复查。 |
| 议题 | `repo:anthropics/claude-code is:issue in:title "certificate"` | 63 | [#21956](https://github.com/anthropics/claude-code/issues/21956) 反馈特定版本 mTLS 异常，仅作为遇到同类问题时复核版本的线索。Cowork 的特定故障需在其自身环境验证。 |

以下 PowerShell 示例可替换查询文本以复跑。查看表格中的历史数字时使用上面的核验日期。

```powershell
$query = 'httpstat in:name language:Go fork:false archived:false is:public'
gh api -X GET search/repositories -f q=$query -f sort=stars -f order=desc -f per_page=5 --jq '{total:.total_count,incomplete:.incomplete_results,hits:[.items[].full_name]}'

$query = 'repo:anthropics/claude-code is:issue in:title "certificate"'
gh api -X GET search/issues -f q=$query -f sort=comments -f order=desc -f per_page=5 --jq '{total:.total_count,incomplete:.incomplete_results,hits:[.items[].html_url]}'
```

0.3.0 的 6 个 GitHub 来源继续保留。新增目录条目注明哪些是已有依赖、哪些仅用于核对设计或说明现象。本轮检索没有新增运行时依赖。[0.3.0 来源记录](diagnostics-notes.md) · [完整界面目录](../frontend/src/diagnostics/references.ts) · [Go 依赖](../go.mod)
