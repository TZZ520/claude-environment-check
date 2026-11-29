import { useEffect, useRef, useState } from 'react'
import { fetchServiceStatus, type parseServiceStatus } from './serviceStatus'

type Snapshot = ReturnType<typeof parseServiceStatus>
export function OfficialServiceStatus() {
  const [result, setResult] = useState<Snapshot>()
  const [checkedAt, setCheckedAt] = useState<Date>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const active = useRef<AbortController | null>(null)
  useEffect(() => () => { active.current?.abort(); active.current = null }, [])

  async function refresh() {
    if (active.current) return
    const request = new AbortController()
    active.current = request
    const timeout = window.setTimeout(() => request.abort(), 8000)
    setBusy(true)
    setResult(undefined)
    setError('')
    try {
      const snapshot = await fetchServiceStatus(request.signal)
      if (active.current === request) setResult(snapshot)
    } catch (err) {
      if (active.current === request) {
        const detail = request.signal.aborted ? '查询超时。' : err instanceof Error && err.message.startsWith('官方状态页') ? err.message : '未能读取官方状态页。'
        setError(detail + ' 可重试，或打开官方页面核对。')
      }
    } finally {
      window.clearTimeout(timeout)
      if (active.current === request) {
        active.current = null
        setCheckedAt(new Date())
        setBusy(false)
      }
    }
  }
  return <section className="panel official-status" aria-label="Claude 官方服务状态">
    <div className="diag-head"><h2>Claude 官方服务状态</h2>
      <button disabled={busy} onClick={refresh}>{busy ? '查询中…' : '查询官方状态'}</button></div>
    <p>点击后向官方状态页查询，三个组件分别显示。账号自身的错误见本次扫描或导入记录。</p>
    <div aria-live="polite">
      {error && <p>{error}</p>}
      {result && <><ul>{result.rows.map(row => <li key={row.name}>{row.name}　{row.label}</li>)}</ul>
        <small>官方状态页更新时间　{result.updatedAt ? new Date(result.updatedAt).toLocaleString() : '未公布'}</small></>}
      {!busy && checkedAt && <small>本机查询时间　{checkedAt.toLocaleString()}</small>}
    </div>
    <a href="https://status.claude.com/" target="_blank" rel="noreferrer">查看官方事件记录</a>
  </section>
}
