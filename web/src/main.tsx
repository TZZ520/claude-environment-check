import React, { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { scanEnvironment } from './browserScan'
import type { Check, Report, Route, Status } from './types'
import './style.css'
import { OfficialServiceStatus } from '../../frontend/src/diagnostics/OfficialServiceStatus'
import { DiagnosticWorkspace } from '../../frontend/src/diagnostics/Workspace'

const defaultProbe = ''
// Only the explicitly launched loopback server injects this per-process token.
// The static website keeps its existing browser-only behavior.
const localToken = document.querySelector<HTMLMetaElement>('meta[name="local-session"]')?.content || ''
const localMode = Boolean(localToken) && location.protocol === 'http:' && ['127.0.0.1', '[::1]', '::1'].includes(location.hostname)
type RouteWithProxy = Route & { proxy?: string; error?: string; egress_proxy?: string; geo_source?: string; geo_error?: string }

async function observeLocalBrowserTLS(): Promise<Record<string, string>> {
  const request = (path: string) => fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Local-Scan-Token': localToken }, body: '{}' })
  try {
    const start = await request('/api/browser-tls/start')
    if (!start.ok) throw new Error('无法启动本机 TLS 观察')
    const { address } = await start.json() as { address: string }
    if (!/^127\.0\.0\.1:(?:[1-9]\d{0,4})$/.test(address) || Number(address.split(':')[1]) > 65535) throw new Error('本机监听地址无效')
    // The one-shot listener deliberately does not complete TLS and installs no certificate.
    // The rejected fetch is expected after the browser has sent its ClientHello.
    void fetch('https://' + address + '/', { mode: 'no-cors', cache: 'no-store' }).catch(() => {})
    const response = await request('/api/browser-tls/result')
    if (!response.ok) throw new Error(await response.text())
    const result = await response.json() as { ja3?: string; ja3_hash?: string }
    if (!result.ja3 || !result.ja3_hash) throw new Error('未取得完整指纹')
    return { status: 'pass', ja3: result.ja3, ja3_hash: result.ja3_hash }
  } catch (e) {
    return { status: 'unknown', reason: e instanceof Error ? e.message : String(e) }
  }
}

function App() {
  const [probe, setProbe] = useState(defaultProbe)
  const [timeout, setTimeoutSeconds] = useState(8)
  const [fallback, setFallback] = useState(true)
  const [profile, setProfile] = useState('all')
  const [authenticated, setAuthenticated] = useState(false)
  const [running, setRunning] = useState(false)
  const [progress, setProgress] = useState('')
  const [report, setReport] = useState<Report | null>(null)
  const [error, setError] = useState('')
  const [expert, setExpert] = useState(false)

  async function run() {
    setRunning(true)
    setError('')
    setProgress('正在准备检测。')
    try {
      if (localMode) {
        setProgress('正在调用本机扫描器，分别检查系统设置和网络连接。')
        const browserTLS = observeLocalBrowserTLS()
        const response = await fetch('/api/scan', {
          method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Local-Scan-Token': localToken },
          body: JSON.stringify({ profile, authenticated, timeout_seconds: Math.min(15, Math.max(1, timeout)), public_fallback: fallback, probe_url: probe.trim() })
        })
        if (!response.ok) throw new Error('本机扫描失败：' + await response.text())
        const result = await response.json() as Report
        setReport({ ...result, routes: result.routes || [], checks: result.checks || [], evidence: result.evidence || [], recommendations: result.recommendations || [], metadata: { ...result.metadata, mode: 'local', browser_tls_local: await browserTLS } })
      } else {
        setReport(await scanEnvironment({ probe_url: probe, timeout_seconds: timeout, public_fallback: fallback }, setProgress))
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setRunning(false)
      setProgress('')
    }
  }

  return <div className="app">
    <header>
      <div>
        <b>Claude Environment Check Web</b>
        <span>{localMode ? '本机扫描模式' : '网页版独立检测工具'}</span>
      </div>
      <a href="https://docs.anthropic.com/" target="_blank" rel="noreferrer">官方文档</a>
    </header>

    <main>
      <section className="hero">
        <div>
          <p className="eyebrow">{localMode ? 'LOCAL / 本机受控扫描' : 'Browser-only / 不依赖 Windows 客户端'}</p>
          <h1>{localMode ? '检测本机和 Claude 网络环境' : '打开网址即可检测当前浏览器网络环境'}</h1>
          {localMode ? <p>由你主动启动的本机程序执行检测，读取本机网络设置并连接官方和第三方诊断服务；请求来源对这些服务可见。同时会向本机临时端口发送 TLS ClientHello 以观察浏览器指纹，不安装证书，连接失败属于预期。可在下方单独开启使用本机环境密钥的鉴权检查。</p> : <p>此网页独立运行，不会自动启动或连接本机工具。本机网页检测可运行“启动本机网页检测.cmd”；独立桌面端可运行 ClaudeEnvironmentCheck.exe。发布版本请以 <a href="https://github.com/TZZ520/claude-environment-check/releases" target="_blank" rel="noreferrer">GitHub 发行页</a>实际版本为准。</p>}
        </div>
        <button className="primary" onClick={run} disabled={running}>{running ? '正在检测...' : report ? '重新检测' : localMode ? '开始本机检测' : '开始检测'}</button>
      </section>

      <section className="settings">
        {localMode && <label>检查路径
          <select value={profile} onChange={e => setProfile(e.target.value)}><option value="all">直连、环境变量及可用的 Windows 系统代理</option><option value="direct">仅直连</option><option value="system-proxy">仅环境变量代理</option></select>
        </label>}
        <label>{localMode ? '自建 Probe 地址（可留空；回环只观察本机）' : '自建公网 Probe 地址（未部署可留空）'}
          <input value={probe} onChange={e => setProbe(e.target.value)} placeholder="https://probe.example.com" />
        </label>
        {localMode && <label className="checkline"><input type="checkbox" checked={authenticated} onChange={e=>setAuthenticated(e.target.checked)} />使用本机检测进程的环境密钥向官方进行鉴权检查</label>}
        <label>每项最多等待秒数
          <input type="number" min={3} max={localMode ? 15 : 30} value={timeout} onChange={e => setTimeoutSeconds(Math.min(localMode ? 15 : 30, Math.max(3, Number(e.target.value) || 8)))} />
        </label>
        <label className="checkline">
          <input type="checkbox" checked={fallback} onChange={e => setFallback(e.target.checked)} />
          {localMode ? '允许公开 IP 服务回退（其他网络检查仍会请求相应服务）' : '允许查询公开 IP 服务并连接 Postman 公共 WebSocket（服务商会看到请求来源）'}
        </label>
      </section>

      {running && <p className="scan-progress" role="status" aria-live="polite">{progress}</p>}
      {error && <div className="error">{error}</div>}
      <DiagnosticWorkspace key={report?.generated_at||"initial"} report={report}/>
      <OfficialServiceStatus/>
      {report ? <details className="panel"><summary>设备、网络和原始扫描证据</summary><ReportView report={report} expert={expert} setExpert={setExpert} /></details> : <Empty running={running} />}
    </main>
  </div>
}

function Empty({ running }: { running: boolean }) {
  return <section className="empty">
    <div className="orb">⌁</div>
    <h2>{running ? '检测中，请稍等' : '还没有检测结果'}</h2>
    <p>{localMode ? '点击后由本机读取系统与网络设置，并分别检查公网地址、官方接口、DNS、TLS 和实时连接。' : '允许公开服务时可尝试公网 IP 查询和第三方 WebSocket 握手；比较出口、观察 DNS 解析器或浏览器 TLS 指纹需要相应的公网 Probe 和 DNS 配置。'}</p>
  </section>
}

function ReportView({ report, expert, setExpert }: { report: Report; expert: boolean; setExpert: (v: boolean) => void }) {
  const groups = groupChecks(report.checks)
  const publicRoute = report.routes.find(r => r.public_ip)
  const isLocal = report.metadata?.mode === 'local'
  const limitations = Array.isArray(report.metadata?.limitations) ? report.metadata.limitations as string[] : []
  const browserTLS = report.metadata?.browser_tls_local as Record<string, string> | undefined
  return <>
    <section className="scores">
      <Score title="有明确结果的检查权重" value={report.coverage} mode="coverage" />
      <div className="summary">
        <b>{summary(report)}</b>
        <span>用时 {(report.duration_ms / 1000).toFixed(1)} 秒 · {report.checks.length} 项检查</span>
      </div>
    </section>

    <section className="panel warn-panel">
      <h2>结果说明与限制</h2>
      <p>本工具无法读取 Anthropic 内部风控，也不能判断账号是否安全或使用是否获准。请以 <a href="https://support.claude.com/en/articles/8461763-where-can-i-access-claude" target="_blank" rel="noreferrer">官方支持地区</a> 和实际所在地为准。</p>
      <ul>
        {(isLocal ? ['本机扫描显示各项实际观察；未知不代表安全或不安全。', '不同目标的代理配置、DNS 和证书可能不同，不能将探测结果直接等同于 Claude 实际请求。', '如需公网 DNS 解析器出口及浏览器 TLS 指纹，需要独立公网观察点。'] : limitations).map((x, i) => <li key={i}>{x}</li>)}
      </ul>
    </section>

    <section className="panel">
      <div className="panel-head">
        <h2>独立观测结果</h2>
      </div>
      <p>以下信息来自不同检查；出口查询结果不能证明 Claude 请求使用相同路径。</p>
      {isLocal ? <div className="local-routes">{report.routes.map((r, i) => <div className="route-node" key={i}>
        <b>{r.name === 'direct' ? '直连观测' : r.name === 'environment' ? '环境变量代理观测' : r.name === 'windows-system' ? 'Windows 系统代理观测' : r.name}</b>
        <span>公网地址：{r.public_ip || '未确认'}；查询来源：{r.source || '未记录'}{(r as RouteWithProxy).egress_proxy ? '；出口查询所用代理：' + (r as RouteWithProxy).egress_proxy : ''}{(r as RouteWithProxy).proxy ? '；路径代理：' + (r as RouteWithProxy).proxy : ''}</span>
        {(r.country || r.country_code || r.asn || r.organization) && <span>；地区/网络归属：{[r.country || r.country_code, r.asn, r.organization].filter(Boolean).join(' / ')}{(r as RouteWithProxy).geo_source ? '（来源：' + (r as RouteWithProxy).geo_source + '）' : ''}</span>}
        {(r as RouteWithProxy).geo_error && <span>；地区查询未完成：{(r as RouteWithProxy).geo_error}</span>}
        {(r as RouteWithProxy).error && <span>；说明：{(r as RouteWithProxy).error}</span>}
      </div>)}</div> : <div className="route">
        <RouteNode title="浏览器" text={String(report.platform.browser || report.platform.os || 'Browser')} />
        <RouteNode title="浏览器出口观察" text={publicRoute?.public_ip ? publicRoute.public_ip + ' / ' + (publicRoute.source || '未知来源') : '未测到公网地址'} />
        <RouteNode title="Claude 官方服务的浏览器请求" text={statusText(report.checks.find(c => c.id === 'anthropic.web_access')?.status || 'unknown')} />
      </div>}
    </section>

    {isLocal && <section className="panel"><h2>本机读取到的设置</h2><p>系统：{String(report.platform.os || '未知')}；时区：{String(report.platform.timezone || '未知')}；语言：{String(report.platform.locale || '未知')}</p><p>Claude Code：{String(report.platform.claude_version || report.platform.claude_path || '未发现或未能读取')}；系统代理：{String(report.platform.system_proxy || '未读取到')}</p><p>本机 DNS：{Array.isArray(report.platform.dns_servers) && report.platform.dns_servers.length ? report.platform.dns_servers.join('、') : '未读取到'}</p></section>}
    {isLocal && <section className="panel"><h2>本机回环 TLS 指纹</h2>{browserTLS?.status === 'pass' ? <><p>已观察到本页触发的回环端口 ClientHello，JA3 哈希：<code>{browserTLS.ja3_hash}</code></p><details><summary>查看 JA3 原始值</summary><pre>{browserTLS.ja3}</pre></details></> : <p>未能观察：{browserTLS?.reason || '浏览器没有返回可用的 ClientHello'}</p>}<p>本观察不验证发起连接的进程身份；不会验证或安装证书，也不代表 Claude 或公网服务器看到的 TLS 指纹。</p></section>}

    <section className="panel">
      <div className="panel-head">
        <h2>检查结果</h2>
        <button onClick={() => setExpert(!expert)}>{expert ? '隐藏技术细节' : '显示技术细节'}</button>
      </div>
      {Object.entries(groups).map(([name, items]) => <div className="group" key={name}>
        <h3>{categoryName(name)}</h3>
        {items.map(c => <CheckRow key={c.id} check={c} expert={expert} local={isLocal} />)}
      </div>)}
    </section>

    {report.evidence.length > 0 && <section className="panel">
      <h2>为什么这样判断</h2>
      {report.evidence.map((e, i) => <div className="evidence" key={i}><span>{e.message}</span><em>{e.confidence}</em></div>)}
    </section>}

    <section className="panel">
      <h2>建议</h2>
      <ul>{(isLocal ? ['请逐项展开查看原始证据与错误；本机地址和公网地址应分开判断。', '环境变量代理不一定等于系统代理或 Claude 实际配置，请结合网络设置核对。'] : report.recommendations).map((x, i) => <li key={i}>{x}</li>)}</ul>

    </section>
  </>
}

function Score({ title, value, mode }: { title: string; value: number; mode: 'coverage' }) {
  const level = value < 65 ? 'red' : value < 80 ? 'yellow' : 'green'
  return <div className={'score ' + level}>
    <div className="circle" style={{ '--p': String(value * 3.6) + 'deg' } as React.CSSProperties}><b>{value}</b><span>%</span></div>
    <div><strong>{title}</strong><small>{scoreText(value, mode)}</small></div>
  </div>
}

function RouteNode({ title, text }: { title: string; text: string }) {
  return <div className="route-node"><b>{title}</b><span>{text}</span></div>
}

const localTitles: Record<string, string> = {
  'system.readiness': '系统与 Claude Code 安装', 'network.config': '代理和证书环境配置', 'system.proxy': 'Windows 系统代理配置',
  'egress.ip_type': '公网出口与运营商线索', 'anthropic.access': 'Claude 官方接口连接',
  'tls.integrity': 'Claude 接口 TLS 证书', 'route.consistency': '不同路径的出口观察',
  'dns.consistency': '系统 DNS 与公开解析结果', 'websocket.access': 'WebSocket 连接能力',
  'anthropic.authenticated': 'API 身份验证', 'claude.auth_status': 'Claude 登录状态', 'claude.doctor': 'Claude 自带检查'
}

function localSummary(check: Check): string {
  const status = check.status
  switch (check.id) {
    case 'system.readiness': return status === 'pass' ? '已读取系统信息并找到 Claude Code。' : '系统信息已读取；Claude Code 的安装或版本需要留意，展开查看详情。'
    case 'system.proxy': return '已检查 Windows 用户代理配置；手动代理、例外规则和 PAC 的支持范围请展开查看。'
    case 'network.config': return '已检查代理和证书相关配置；展开查看哪些设置存在及其限制。'
    case 'egress.ip_type': return '出口地址及运营商线索见路径观察；无法仅凭名称确认住宅或静态 IP。'
    case 'anthropic.access': return status === 'pass' ? '至少一条路径取得官方接口响应；展开查看每个请求的状态。' : '官方接口的各条路径未全部正常；展开查看 HTTP 状态或连接错误。'
    case 'tls.integrity': return status === 'pass' ? '已取得至少一条路径的 TLS 连接信息；展开查看版本和证书。' : '部分路径未取得 TLS 状态；展开查看各路径原因。'
    case 'route.consistency': return '分别观察直连、环境代理和可用的系统代理出口；展开查看是否能够比较。'
    case 'dns.consistency': return '系统与公开解析器的结果及差异见详情；不同地址不必然表示异常。'
    case 'websocket.access': return status === 'pass' ? '至少一条路径建立了 WebSocket；展开查看目标和各路径结果。' : '未取得完整的 WebSocket 连接结果；展开查看各路径原因。'
    case 'claude.auth_status': return status === 'pass' ? '本机 Claude 命令显示已登录；尚未验证账号权限。' : status === 'warn' && check.evidence?.logged_in === false ? '本机 Claude 命令显示未登录；没有尝试登录。' : '未能确认本机 Claude 登录状态；展开查看原因。'
    default: return ({pass:'该检查已取得结果，展开查看详细证据。', warn:'该检查需要留意，展开查看原因和证据。', fail:'该检查未通过，展开查看原因和证据。', unknown:'当前条件下未能确定，展开查看原因和证据。'} as Record<Status,string>)[status] || '展开查看详细证据。'
  }
}

function CheckRow({ check, expert, local }: { check: Check; expert: boolean; local: boolean }) {
  const title = local ? (localTitles[check.id] || check.title) : check.title
  const description = local ? localSummary(check) : check.summary
  return <details className={'check ' + check.status} open={expert || check.status === 'fail'}>
    <summary><StatusBadge status={check.status} /><b>{title}</b><span>{description}</span></summary>
    <pre>{JSON.stringify({ id: check.id, 原始结果: check.summary, 来源: check.source, 证据: check.evidence }, null, 2)}</pre>
  </details>
}

function StatusBadge({ status }: { status: Status }) {
  return <i className={'badge ' + status}>{statusText(status)}</i>
}

function statusText(status: Status) {
  return status === 'pass' ? '已观察' : status === 'warn' ? '需留意' : status === 'fail' ? '连接失败' : '无法判断'
}

function scoreText(value: number, _mode: 'coverage') {
  return value >= 80 ? '检测较完整' : value >= 50 ? '部分完成' : '很多项目无法判断'
}

function summary(r: Report) {
  if (r.checks.some(c => c.status === 'fail')) return '部分连接检查失败，请查看详情。'
  return '请结合每项来源和无法判断的项目阅读结果。'
}

function groupChecks(checks: Check[]) {
  const out: Record<string, Check[]> = {}
  for (const c of checks) (out[c.category] ||= []).push(c)
  return out
}

function categoryName(name: string) {
  return ({ system: '电脑/浏览器地区环境', proxy: '公网出口和代理类型', dns: '网址解析', tls: '加密连接', websocket: '实时连接', network: 'Claude 官方服务' } as Record<string, string>)[name] || name
}

createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>)
