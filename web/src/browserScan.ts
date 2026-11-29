import type { Check, Evidence, Report, Route, ScanOptions, Status } from './types'

type ProbeSession = { token: string; dns_name?: string }
type Observe = { ip?: string; country?: string; countryCode?: string; country_code?: string; asn?: string | number; organization?: string; tls?: Record<string, unknown>; http_version?: string }
type DNSObserve = { observed?: boolean; resolver_ip?: string; country?: string; country_code?: string; asn?: string | number; organization?: string }

export async function scanEnvironment(opts: ScanOptions, onProgress: (message: string) => void = () => {}): Promise<Report> {
  const started = Date.now()
  const timeoutMs = Math.max(3000, (Number(opts.timeout_seconds) || 8) * 1000)
  const platform = collectPlatform()
  const checks: Check[] = []
  const routes: Route[] = []
  const evidence: Evidence[] = []

  onProgress('已读取浏览器信息，正在检查 Probe 配置。')
  checks.push(browserProfileCheck(platform))

  const probe = normalizeProbe(opts.probe_url)
  let session: ProbeSession | null = null
  if (probe) {
    try {
      onProgress('正在创建 Probe 会话并观察浏览器出口。')
      session = await withTimeout(createSession(probe), timeoutMs, 'Probe 会话超时')
      const obs = await withTimeout(observeProbe(probe, session.token), timeoutMs, 'Probe 出口观察超时')
      const route = routeFromObserve(obs, 'browser-probe', probe)
      routes.push(route)
      const nonPublic = Boolean(obs.ip && isIPAddress(obs.ip) && !isPublicAddress(obs.ip))
      checks.push(check('route.web_probe', 'proxy', 'Probe 观察到的来源地址', route.public_ip ? 'pass' : 'unknown', route.public_ip ? 'Probe 看到的来源地址为非私有地址；它是否代表目标服务的出口仍需核对。' : nonPublic ? 'Probe 看到的是回环、私网或保留地址，不能作为公网出口。' : 'Probe 未返回可判断的公网来源地址。', 20, Boolean(route.public_ip), probe, { observe: obs }))
      const hasTLS = Boolean(obs.tls && ['version', 'ja3', 'ja3_hash'].some(key => typeof obs.tls?.[key] === 'string' && String(obs.tls[key]).trim()))
      checks.push(check('tls.web_probe', 'tls', '浏览器 TLS 指纹观察', hasTLS ? 'pass' : 'unknown', hasTLS ? 'Probe 返回了 TLS 版本或 JA3 信息；这不代表 Claude Code 客户端。' : 'Probe 未返回 TLS 版本或 JA3；HTTP 连接及前置代理终止 TLS 都可能导致无法观察。', 10, hasTLS, probe, obs.tls || {}))
    } catch (err) {
      checks.push(unknown('route.web_probe', 'proxy', '网页观察到的公网出口', '自建 Probe 不可用：' + errorText(err), 20, probe))
      checks.push(unknown('tls.web_probe', 'tls', '浏览器 TLS 指纹观察', '没有可用 Probe，无法观察 TLS 指纹。', 10, probe))
    }
  } else {
    onProgress('未配置 Probe，DNS、WebSocket 和 TLS 观察将标记为无法判断。')
    checks.push(unknown('route.web_probe', 'proxy', '网页观察到的公网出口', '未填写 Probe 地址；如需有限公网 IP 查询，可选择公开回退服务。', 20, 'browser'))
    checks.push(unknown('tls.web_probe', 'tls', '浏览器 TLS 指纹观察', '未填写 Probe 地址，无法观察 TLS 指纹。', 10, 'browser'))
  }

  if (!routes.some(route => route.public_ip) && opts.public_fallback) {
    try {
      const { route, failures } = await publicFallback(timeoutMs, onProgress)
      routes.push(route)
      checks.push(check('route.public_fallback', 'proxy', '公开服务看到的公网出口', route.public_ip ? 'pass' : 'unknown', route.public_ip ? '已通过 ' + route.source + ' 观察到公网出口。该服务不提供地区或账号状态。' + (failures.length ? ' 前序服务未成功：' + failures.join('；') : '') : '公开服务未返回公网出口。', 10, Boolean(route.public_ip), route.source || 'public', { route, failures }))
    } catch (err) {
      checks.push(unknown('route.public_fallback', 'proxy', '公开服务看到的公网出口', '公开回退服务不可用：' + errorText(err), 10, 'public fallback'))
    }
  }

  const route = routes.find(r => r.public_ip) || routes[0]
  checks.push(ipTypeCheck(route))

  if (probe && session) {
    onProgress('正在检查 Probe 的 WebSocket 和 DNS 观察。')
    const probeRoute = routes.find(r => r.name === 'browser-probe')
    const ws = await websocketCheck(probe, session.token, probeRoute?.public_ip, timeoutMs)
    checks.push(ws.check)
    if (probeRoute && ws.ip) {
      probeRoute.websocket = ws.check.status
      probeRoute.websocket_ip = ws.ip
    }
    checks.push(await dnsCheck(probe, session, timeoutMs))
  } else {
    checks.push(unknown('websocket.web_probe', 'websocket', 'WebSocket 出口观察', '未填写 Probe 地址，无法比较 WebSocket 出口。', 10, 'browser'))
    checks.push(unknown('dns.web_probe', 'dns', 'DNS 解析出口观察', '未填写 Probe 地址，无法观察 DNS 解析器出口。', 10, 'browser'))
    if (opts.public_fallback) {
      onProgress('正在测试到 Postman 公共服务的 WebSocket 握手。')
      checks.push(await publicWebSocketCheck(timeoutMs))
    }
  }

  onProgress('正在发起 Claude 官方服务的浏览器基础请求。')
  checks.push(await anthropicCheck(timeoutMs))
  checks.push(unknown('local.proxy.web_limit', 'proxy', '系统代理/PAC 读取', '网页没有本地权限，不能读取系统代理、PAC 或代理认证信息。', 5, 'browser limitation'))
  checks.push(unknown('local.ca.web_limit', 'tls', '系统证书库读取', '网页没有本地权限，不能读取系统 CA、企业证书或证书替换情况。', 5, 'browser limitation'))
  checks.push(unknown('local.claude.web_limit', 'system', 'Claude Code 安装状态', '网页没有本地权限，不能检查 Claude Code 是否安装或登录。', 5, 'browser limitation'))

  const limitations = [
    '网页版不能读取系统代理/PAC、本机 DNS 配置、CA 证书库、Claude Code 安装状态或 CLI 登录状态。',
    'Claude 官方服务检测使用浏览器 no-cors 请求，无法读取 HTTP 状态或内容，不能确认接口可用。',
    'TLS/JA3 只代表浏览器访问 Probe 时的观测结果，不代表 Claude Code 客户端。'
  ]
  const recommendations = []
  recommendations.push('请检查失败或未完成的连接项目；语言、时区和 IP 数据不能证明实际所在地或账号状态。')
  recommendations.push('请以 Anthropic 官方支持地区与账号政策为准；本工具无法预测平台风控结果。')
  recommendations.push(...limitations)

  return {
    schema_version: '2.0.0',
    tool_version: '0.3.1-web',
    rules_version: '2026.11.30-web',
    generated_at: new Date().toISOString(),
    duration_ms: Date.now() - started,
    platform,
    routes,
    checks,
    coverage: calculateCoverage(checks),
    evidence,
    recommendations,
    privacy_redactions: ['API Key、代理密码、本机文件不会被网页读取或写入报告。'],
    metadata: { mode: 'standalone-web', limitations }
  }
}

async function publicWebSocketCheck(timeoutMs: number): Promise<Check> {
  const started = Date.now()
  const host = 'ws.postman-echo.com'
  return await new Promise(resolve => {
    let done = false
    let ws: WebSocket | undefined
    const finish = (ok: boolean, detail: string) => {
      if (done) return
      done = true
      window.clearTimeout(timer)
      try { ws?.close() } catch { /* 已关闭 */ }
      resolve(check('websocket.public', 'websocket', '公共 WebSocket 握手', ok ? 'pass' : 'warn', detail + ' 该测试只涉及浏览器与第三方服务，不能证明 Claude 或本地客户端连通。', 5, true, host, {}, Date.now() - started))
    }
    const timer = window.setTimeout(() => finish(false, '公共服务连接超时。'), timeoutMs)
    try {
      ws = new WebSocket('wss://' + host + '/raw')
      ws.onopen = () => finish(true, '已与 Postman 公共服务建立 WebSocket 连接。')
      ws.onerror = () => finish(false, '未能连接 Postman 公共服务。')
    } catch { finish(false, '无法创建公共 WebSocket 连接。') }
  })
}

function collectPlatform(): Record<string, unknown> {
  const intl = Intl.DateTimeFormat().resolvedOptions()
  const parts = new Intl.NumberFormat().formatToParts(12345.6)
  return {
    os: browserOS(),
    architecture: browserArch(),
    browser: browserName(),
    timezone: intl.timeZone || '',
    utc_offset: offset(),
    locale: navigator.language || intl.locale || '',
    system_locale: intl.locale || navigator.language || '',
    user_languages: Array.from(navigator.languages || []),
    format_settings: {
      decimal: parts.find(p => p.type === 'decimal')?.value || '',
      group: parts.find(p => p.type === 'group')?.value || '',
      calendar: intl.calendar,
      numbering_system: intl.numberingSystem
    },
    online: navigator.onLine,
    hardware_concurrency: navigator.hardwareConcurrency,
    device_memory_gb: (navigator as any).deviceMemory
  }
}

function browserProfileCheck(platform: Record<string, unknown>): Check {
  return check('browser.settings', 'system', '浏览器设置', 'pass', '已读取浏览器配置的语言和时区。', 0, true, 'browser Intl/Navigator', { locale: platform.locale, timezone: platform.timezone })
}

async function createSession(probe: string): Promise<ProbeSession> {
  const r = await fetch(probe + '/v1/session', { method: 'POST', cache: 'no-store' })
  if (!r.ok) throw new Error('HTTP ' + r.status)
  const j = await r.json()
  if (!j.token) throw new Error('Probe 未返回 token')
  return j
}

async function observeProbe(probe: string, token: string): Promise<Observe> {
  const r = await fetch(probe + '/v1/observe?session=' + encodeURIComponent(token), { cache: 'no-store' })
  if (!r.ok) throw new Error('HTTP ' + r.status)
  return await r.json()
}

function routeFromObserve(o: Observe, name: string, source: string): Route {
  return { name, public_ip: o.ip && isPublicAddress(o.ip) ? o.ip : '', country: o.country || '', country_code: o.country_code || o.countryCode || '', asn: asn(o.asn), organization: o.organization || '', source, websocket: 'unknown', tls: o.tls || {} }
}

async function publicFallback(timeoutMs: number, onProgress: (message: string) => void): Promise<{ route: Route; failures: string[] }> {
  const services = [
    { name: 'api64.ipify.org', url: 'https://api64.ipify.org?format=json', json: true },
    { name: 'api.ipify.org', url: 'https://api.ipify.org?format=json', json: true },
    { name: 'icanhazip.com', url: 'https://icanhazip.com/', json: false },
  ]
  const failures: string[] = []
  for (const service of services) {
    onProgress('正在查询公开出口：' + service.name + (failures.length ? '；前面失败：' + failures.join('、') : ''))
    const controller = new AbortController()
    const timer = window.setTimeout(() => controller.abort(), timeoutMs)
    try {
      const response = await fetch(service.url, { cache: 'no-store', signal: controller.signal })
      if (!response.ok) throw new Error('HTTP ' + response.status)
      const ip = String(service.json ? (await response.json()).ip || '' : await response.text()).trim()
      if (!isIPAddress(ip) || !isPublicAddress(ip)) throw new Error('未返回有效的公网 IP')
      return { route: { name: 'public-fallback', public_ip: ip, source: service.name, websocket: 'unknown' }, failures }
    } catch (err) {
      failures.push(service.name + '：' + (err instanceof Error && err.name === 'AbortError' ? '超时' : errorText(err)))
    } finally { window.clearTimeout(timer) }
  }
  throw new Error(failures.join('；'))
}

function isIPAddress(ip: string): boolean {
  if (ip.includes(':')) {
    try { return new URL('http://[' + ip + ']/').hostname.startsWith('[') } catch { return false }
  }
  const parts = ip.split('.')
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)
}

function isPublicAddress(ip: string): boolean {
  if (!isIPAddress(ip)) return false
  if (ip.includes(':')) {
    // Global-unicast only; IPv4-mapped and documentation prefixes remain unknown.
    const canonical = new URL('http://[' + ip + ']/').hostname.slice(1, -1).toLowerCase()
    const first = parseInt(canonical.split(':')[0] || '0', 16)
    return first >= 0x2000 && first <= 0x3fff && !canonical.startsWith('2001:db8:') && canonical !== '2001:db8::'
  }
  const [a, b, c] = ip.split('.').map(Number)
  return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113))
}

async function websocketCheck(probe: string, token: string, httpIP: string | undefined, timeoutMs: number): Promise<{ check: Check; ip?: string }> {
  const started = Date.now()
  try {
    const url = probe.replace(/^https:/, 'wss:').replace(/^http:/, 'ws:') + '/v1/ws?session=' + encodeURIComponent(token)
    const data = await withTimeout(openWS(url), timeoutMs, 'WebSocket 超时') as Record<string, unknown>
    const ip = String(data.ip || '')
    const same = Boolean(ip && httpIP && ip === httpIP)
    return { ip, check: check('websocket.web_probe', 'websocket', 'WebSocket 出口观察', ip ? (!httpIP ? 'unknown' : same ? 'pass' : 'warn') : 'unknown', ip ? (same ? 'WebSocket 与 HTTP 出口一致。' : 'WebSocket 与 HTTP 出口不一致或无法比较。') : 'WebSocket 没有返回出口。', 10, Boolean(ip), probe, { websocket_ip: ip, http_ip: httpIP || '', same_exit: same }, Date.now() - started) }
  } catch (err) {
    return { check: unknown('websocket.web_probe', 'websocket', 'WebSocket 出口观察', 'WebSocket 连接失败：' + errorText(err), 10, probe) }
  }
}

function openWS(url: string): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url)
    const timer = window.setTimeout(() => { try { ws.close() } catch {}; reject(new Error('timeout')) }, 8000)
    ws.onmessage = e => { window.clearTimeout(timer); try { resolve(JSON.parse(String(e.data))) } catch { resolve({ raw: String(e.data) }) }; try { ws.close() } catch {} }
    ws.onerror = () => { window.clearTimeout(timer); reject(new Error('websocket error')) }
    ws.onclose = () => window.clearTimeout(timer)
  })
}

async function dnsCheck(probe: string, session: ProbeSession, timeoutMs: number): Promise<Check> {
  const dnsName = String(session.dns_name || '').trim().replace(/\.$/, '')
  if (!dnsName || dnsName.length > 253 || !/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(dnsName)) return unknown('dns.web_probe', 'dns', 'DNS 解析出口观察', 'Probe 未返回有效的一次性 DNS 名称，无法观察 DNS 解析器。', 10, probe)
  try {
    triggerDNS(dnsName)
    const deadline = Date.now() + timeoutMs
    let last: DNSObserve = {}
    while (Date.now() < deadline) {
      await sleep(Math.min(400, Math.max(0, deadline - Date.now())))
      const remaining = deadline - Date.now()
      if (remaining <= 0) break
      const r = await withTimeout(fetch(probe + '/v1/session/' + encodeURIComponent(session.token) + '/dns', { cache: 'no-store' }), remaining, 'DNS 观察超时')
      if (!r.ok) throw new Error('HTTP ' + r.status)
      last = await withTimeout(r.json(), Math.max(1, deadline - Date.now()), 'DNS 观察超时') as DNSObserve
      if (last.observed && last.resolver_ip) return check('dns.web_probe', 'dns', 'DNS 解析出口观察', 'pass', '权威 DNS 看到解析器出口：' + last.resolver_ip + ' ' + (last.country_code || ''), 10, true, probe, last as Record<string, unknown>)
    }
    return unknown('dns.web_probe', 'dns', 'DNS 解析出口观察', '等待期间未观察到解析记录；请检查 Probe 域名和权威 DNS 配置。', 10, probe)
  } catch (err) {
    return unknown('dns.web_probe', 'dns', 'DNS 解析出口观察', 'DNS 观察失败：' + errorText(err), 10, probe)
  }
}

function triggerDNS(name: string) {
  const host = name.replace(/\.$/, '')
  const link = document.createElement('link')
  link.rel = 'dns-prefetch'
  link.href = '//' + host
  document.head.appendChild(link)
  const img = new Image()
  img.src = 'https://' + host + '/favicon.ico?_=' + Date.now()
  window.setTimeout(() => { try { document.head.removeChild(link) } catch {} }, 3000)
}

async function anthropicCheck(timeoutMs: number): Promise<Check> {
  const started = Date.now()
  try {
    const r = await withTimeout(fetch('https://api.anthropic.com/', { mode: 'no-cors', cache: 'no-store' }), timeoutMs, 'Claude 官方服务请求超时')
    return check('anthropic.web_access', 'network', 'Claude 官方服务基础连通性', 'unknown', '浏览器请求已返回，但 no-cors 无法读取 HTTP 状态或响应内容，不能确认接口可用或账号状态。', 25, true, 'api.anthropic.com no-cors', { response_type: r.type }, Date.now() - started)
  } catch (err) {
    return check('anthropic.web_access', 'network', 'Claude 官方服务基础连通性', 'fail', '浏览器无法完成到 api.anthropic.com 的基础请求：' + errorText(err), 25, true, 'api.anthropic.com no-cors', { error: errorText(err) }, Date.now() - started)
  }
}

function ipTypeCheck(route?: Route): Check {
  if (!route?.public_ip) return unknown('egress.ip_type', 'proxy', '当前出口 IP 类型', '没有测到公网出口，无法判断 IP 类型。', 15, 'browser')
  const cls = classifyIP([route.organization, route.asn].join(' '))
  return check('egress.ip_type', 'proxy', '出口运营商类型线索', 'unknown', '运营商名称仅可作为参考，无法确认住宅属性、静态分配或平台风控状态。', 15, true, route.source || 'browser', { route, classification: cls })
}

function classifyIP(s: string): { category: string; reason: string } {
  const t = s.toLowerCase()
  const bad = ['amazon','aws','google cloud','microsoft','azure','digitalocean','linode','akamai','ovh','hetzner','vultr','oracle cloud','cloudflare','datacenter','data center','hosting','colo','vpn','proxy','tor','leaseweb','contabo']
  if (bad.some(x => t.includes(x))) return { category: 'provider_name_hosting_indicator', reason: '名称包含托管服务相关关键词，类型待确认' }
  const good = ['comcast','charter','spectrum','verizon','at&t','cox','frontier','centurylink','bt broadband','deutsche telekom','orange','telefonica','vodafone','telstra','bell canada','rogers','xfinity','residential','broadband','cable','fiber']
  if (good.some(x => t.includes(x))) return { category: 'provider_name_isp_indicator', reason: '名称包含运营商相关关键词，类型待确认' }
  return { category: 'unknown', reason: '没有足够信息确定 IP 类型' }
}

function calculateCoverage(checks: Check[]) {
  const total = checks.reduce((sum, c) => sum + c.weight, 0)
  const observed = checks.reduce((sum, c) => sum + (c.status === 'unknown' ? 0 : c.weight), 0)
  return total ? Math.round(observed * 100 / total) : 0
}

function check(id: string, category: string, title: string, status: Status, summary: string, weight: number, observed: boolean, source?: string, evidence?: Record<string, unknown>, duration_ms?: number): Check {
  return { id, category, title, status, summary, weight, observed, source, evidence, duration_ms }
}
function unknown(id: string, category: string, title: string, summary: string, weight: number, source: string) { return check(id, category, title, 'unknown', summary, weight, false, source) }
function normalizeProbe(v: string) { const s = String(v || '').trim().replace(/\/+$/, ''); return s ? (/^https?:\/\//i.test(s) ? s : 'https://' + s) : '' }
function withTimeout<T>(p: Promise<T>, ms: number, msg: string): Promise<T> { return new Promise((res, rej) => { const t = window.setTimeout(() => rej(new Error(msg)), ms); p.then(v => { window.clearTimeout(t); res(v) }, e => { window.clearTimeout(t); rej(e) }) }) }
function sleep(ms: number) { return new Promise(r => window.setTimeout(r, ms)) }
function errorText(e: unknown) { return e instanceof Error ? e.message : String(e) }
function asn(v: unknown) { return v ? (String(v).startsWith('AS') ? String(v) : 'AS' + String(v)) : '' }
function offset() { const m = -new Date().getTimezoneOffset(); const s = m >= 0 ? '+' : '-'; const a = Math.abs(m); return s + String(Math.floor(a / 60)).padStart(2, '0') + ':' + String(a % 60).padStart(2, '0') }
function clamp(v: number) { return Math.max(0, Math.min(100, Math.round(v))) }
function browserOS() { const u = navigator.userAgent; if (/Windows/i.test(u)) return 'Windows 浏览器'; if (/Mac/i.test(u)) return 'macOS 浏览器'; if (/Linux/i.test(u)) return 'Linux 浏览器'; if (/Android/i.test(u)) return 'Android 浏览器'; if (/iPhone|iPad/i.test(u)) return 'iOS 浏览器'; return '未知浏览器平台' }
function browserArch() { const u = navigator.userAgent.toLowerCase(); if (u.includes('arm64') || u.includes('aarch64')) return 'arm64'; if (u.includes('win64') || u.includes('x86_64') || u.includes('wow64')) return 'amd64'; return 'browser-managed' }
function browserName() { const u = navigator.userAgent; if (/Edg\//.test(u)) return 'Edge'; if (/Chrome\//.test(u)) return 'Chrome/Chromium'; if (/Firefox\//.test(u)) return 'Firefox'; if (/Safari\//.test(u)) return 'Safari'; return 'Unknown' }
