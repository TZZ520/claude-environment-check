export const verifiedOn = '2026-11-30'
export const references = [
 {name:'Prometheus blackbox_exporter', terms:'HTTP httptrace TLS certificate expiry', area:'DNS、TCP、TLS 和首字节阶段计时', used:'对每个端点独立保存阶段结果及证书有效期。', modes:'桌面、本机网页',url:'https://github.com/prometheus/blackbox_exporter/blob/master/prober/http.go'},
 {name:'OONI Probe CLI',terms:'network measurement step by step DNS TCP TLS',area:'DNS 和逐步连接观测',used:'按路径、解析服务、记录类型保存独立观测。',modes:'桌面、本机网页',url:'https://github.com/ooni/probe-cli/blob/master/docs/design/dd-003-step-by-step.md'},
 {name:'Microsoft os-proxy-resolver',terms:'Windows PAC auto-detect proxy resolver',area:'Windows 自动代理',used:'区分当前用户配置、目标地址解析以及实际选中的代理。',modes:'Windows 桌面、本机网页',url:'https://github.com/microsoft/os-proxy-resolver'},
 {name:'Rapid7 go-get-proxied',terms:'Windows current user WinHTTP PAC',area:'Windows 系统代理读取',used:'参考 WinHTTP 读取显式代理、PAC 和自动发现配置的方式。',modes:'Windows 桌面、本机网页',url:'https://github.com/rapid7/go-get-proxied/blob/master/winhttp/winhttp.go'},
 {name:'Anthropic Go SDK',terms:'API error response type Retry-After',area:'官方接口状态与限流',used:'按响应类型、HTTP 状态及 Retry-After 解释请求结果。',modes:'桌面、本机网页、报错导入',url:'https://github.com/anthropics/anthropic-sdk-go'},
 {name:'Google HAR Sanitizer',terms:'HTTP report redaction URL authorization cookies',area:'导出隐私',used:'参照敏感请求字段的处理，将分享报告限制在预定义诊断字段内。',modes:'桌面和网页分享报告',url:'https://github.com/google/har-sanitizer'},
 {name:'Claude API 错误文档',terms:'rate_limit_error overloaded_error',area:'官方错误解释',used:'核对 401、403、429、529 等响应和可选重试时间。',modes:'桌面和网页',url:'https://platform.claude.com/docs/en/api/errors'},
 {name:'Claude 帮助中心',terms:'safeguards warnings appeals on hold',area:'账号停用与组织复核',used:'导入的报错明确提到停用或组织暂停时，提供官方复核入口。',modes:'桌面和网页报错导入',url:'https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals'},
]
