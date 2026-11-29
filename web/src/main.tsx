import React, { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { scanEnvironment } from './browserScan'
import type { Check, Report, Route, Status } from './types'
import './style.css'
import { ScanStatusPanel } from '../../frontend/src/diagnostics/ScanStatusPanel'
import { OfficialServiceStatus } from '../../frontend/src/diagnostics/OfficialServiceStatus'
import type { SafeReport } from '../../frontend/src/diagnostics/report'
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
  const [loaded, setLoaded] = useState<SafeReport | null>(null)
  const [error, setError] = useState('')
  const [expert, setExpert] = useState(false)

  async function run() {
    if (running) return
    setRunning(true)
    setReport(null)
    setLoaded(null)
    setError('')
    setProgress('正在准备检测。')
    try {
      if (localMode) {
        setProgress('正在检测本机设置和网络连接。')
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
    <main>
      <ScanStatusPanel mode={localMode ? 'local' : 'browser'} report={loaded ?? report} viewingSaved={!!loaded} running={running} progress={progress} error={error} onScan={run} />
      <OfficialServiceStatus />
      <details className="panel config-panel">
        <summary>检测设置</summary>
        <fieldset className="settings" disabled={running} aria-label="检测设置">
          {localMode && <label>网络路径
            <select value={profile} onChange={e => setProfile(e.target.value)}>
              <option value="all">直连、环境代理及 Windows 系统代理</option>
              <option value="direct">仅直连</option>
              <option value="system-proxy">仅环境变量代理</option>
            </select>
          </label>}
          <label>{localMode ? '自建 Probe 地址（可选）' : '公网 Probe 地址（可选）'}
            <input value={probe} onChange={e => setProbe(e.target.value)} placeholder="https://probe.example.com" />
          </label>
          <label>单项超时（秒）
            <input type="number" min={3} max={localMode ? 15 : 30} value={timeout} onChange={e => setTimeoutSeconds(Math.min(localMode ? 15 : 30, Math.max(3, Number(e.target.value) || 8)))} />
          </label>
          <label className="checkline">
            <input type="checkbox" checked={fallback} onChange={e => setFallback(e.target.checked)} />
            {localMode ? '允许使用公共 IP 查询服务' : '允许公共 IP 查询与 Postman WebSocket 检测'}
          </label>
          {localMode && <label className="checkline"><input type="checkbox" checked={authenticated} onChange={e => setAuthenticated(e.target.checked)} />使用本机环境密钥向 Claude API 验证身份</label>}
        </fieldset>
      </details>
      <DiagnosticWorkspace key={report?.generated_at || 'initial'} report={report} loaded={loaded} setLoaded={setLoaded} />
      {!loaded && report && <details className="panel raw-panel"><summary>设备、网络和原始证据</summary><ReportView report={report} expert={expert} setExpert={setExpert} /></details>}
    </main>
    <footer><span>Claude 环境检测</span><nav aria-label="相关链接">
      <a href="https://code.claude.com/docs/" target="_blank" rel="noreferrer">官方文档</a>
      <a href="https://github.com/TZZ520/claude-environment-check/releases" target="_blank" rel="noreferrer">下载本机版</a>
    </nav></footer>
  </div>
}

function ReportView({ report, expert, setExpert }: { report: Report; expert: boolean; setExpert: (v: boolean) => void }) {
  const groups = groupChecks(report.checks)
  const publicRoute = report.routes.find(r => r.public_ip)
  const isLocal = report.metadata?.mode === 'local'
  const browserTLS = report.metadata?.browser_tls_local as Record<string, string> | undefined
  return <>
    <section className="panel">
      <h2>各路径出口</h2>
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
    {isLocal && <section className="panel"><h2>本机回环 TLS 指纹</h2>{browserTLS?.status === 'pass' ? <><p>已观察到本页触发的回环端口 ClientHello，JA3 哈希：<code>{browserTLS.ja3_hash}</code></p><details><summary>查看 JA3 原始值</summary><pre>{browserTLS.ja3}</pre></details></> : <p>未能观察：{browserTLS?.reason || '浏览器没有返回可用的 ClientHello'}</p>}</section>}

    <section className="panel">
      <div className="panel-head">
        <h2>原始检查记录</h2>
        <button onClick={() => setExpert(!expert)}>{expert ? '隐藏技术细节' : '显示技术细节'}</button>
      </div>
      {Object.entries(groups).map(([name, items]) => <div className="group" key={name}>
        <h3>{categoryName(name)}</h3>
        {items.map(c => <CheckRow key={c.id} check={c} expert={expert} local={isLocal} />)}
      </div>)}
    </section>

    {report.evidence.length > 0 && <section className="panel">
      <h2>诊断依据</h2>
      {report.evidence.map((e, i) => <div className="evidence" key={i}><span>{e.message}</span><em>{e.confidence}</em></div>)}
    </section>}

  </>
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

function CheckRow({ check, expert, local }: { check: Check; expert: boolean; local: boolean }) {
  const title = local ? (localTitles[check.id] || check.title) : check.title
  return <details className={'check ' + check.status} open={expert || check.status === 'fail'}>
    <summary><StatusBadge status={check.status} /><b>{title}</b>{check.duration_ms !== undefined && <small>{check.duration_ms} ms</small>}</summary>
    <pre>{JSON.stringify({ id: check.id, 原始结果: check.summary, 来源: check.source, 证据: check.evidence }, null, 2)}</pre>
  </details>
}

function StatusBadge({ status }: { status: Status }) {
  return <i className={'badge ' + status}>{statusText(status)}</i>
}

function statusText(status: Status) {
  return status === 'pass' ? '已观察' : status === 'warn' ? '需留意' : status === 'fail' ? '连接失败' : '无法判断'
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
