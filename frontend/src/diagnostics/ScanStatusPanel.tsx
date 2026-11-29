import { countCheckStates, obj } from './report'
import './status-panel.css'

type Mode = 'desktop' | 'local' | 'browser'
type Props = {
  report: unknown
  running: boolean
  error?: string
  progress?: string
  onScan: () => void
  viewingSaved?: boolean
  language?: 'zh' | 'en'
  mode: Mode
}
const labels = {
  zh: {
    title: '检测状态', idle: '未开始', running: '检测中', complete: '检测完成', failed: '检测失败', saved: '已打开报告',
    start: '开始检测', startLocal: '开始本机检测', again: '重新检测', retry: '重试',
    desktop: '桌面端', local: '本机网页', browser: '浏览器',
    checks: '项检查', time: '耗时', seconds: '秒', reportTime: '报告时间', noTime: '未记录',
    pass: '已观察', warn: '需留意', fail: '失败', unknown: '未确定',
  },
  en: {
    title: 'Scan status', idle: 'Ready to scan', running: 'Scanning', complete: 'Scan complete', failed: 'Scan failed', saved: 'Saved report',
    start: 'Start scan', startLocal: 'Start local scan', again: 'Scan again', retry: 'Retry',
    desktop: 'Desktop', local: 'Local web', browser: 'Browser',
    checks: 'checks', time: 'Duration', seconds: 's', reportTime: 'Report time', noTime: 'Unknown',
    pass: 'Observed', warn: 'Warnings', fail: 'Failed', unknown: 'Unknown',
  },
} as const

export function ScanStatusPanel({report, running, error, progress, onScan, viewingSaved = false, language = 'zh', mode}: Props) {
  const t = labels[language]
  const data = obj(report)
  const checks = Array.isArray(data.checks) ? data.checks : undefined
  const phase = running ? 'running' : viewingSaved && checks ? 'saved' : error ? 'failed' : checks ? 'complete' : 'idle'
  const showResults = phase === 'complete' || phase === 'saved'
  const counts = countCheckStates(showResults && checks ? checks : [])
  const duration = typeof data.duration_ms === 'number' && Number.isFinite(data.duration_ms) && data.duration_ms >= 0
    ? (data.duration_ms / 1000).toLocaleString(language, {maximumFractionDigits: 1}) : undefined
  const savedAt = phase === 'saved' && typeof data.generated_at === 'string' ? Date.parse(data.generated_at) : NaN
  const action = phase === 'running' ? t.running : phase === 'failed' ? t.retry : phase === 'complete' ? t.again : mode === 'local' ? t.startLocal : t.start

  return <section className="scan-status-panel" data-phase={phase} aria-label={t.title}>
    <div className="scan-status-heading">
      <div className="scan-status-copy">
        <div className="scan-status-label">{t.title}<span>{t[mode]}</span></div>
        <div role="status" aria-live="polite" aria-atomic="true">
          <h1>{t[phase]}</h1>
          {phase === 'running' && progress && <p>{progress}</p>}
          {phase === 'failed' && <p className="scan-status-error">{error}</p>}
          {showResults && checks && <p>{checks.length} {t.checks}{duration !== undefined && <> · {t.time} {duration} {t.seconds}</>}</p>}
          {phase === 'saved' && <p>{t.reportTime}　{Number.isFinite(savedAt) ? new Date(savedAt).toLocaleString(language) : t.noTime}</p>}
        </div>
      </div>
      <button type="button" className="scan-status-action" disabled={running} onClick={onScan}>{action}</button>
    </div>
    {showResults && <dl className="scan-status-counts">
      {(['pass','warn','fail','unknown'] as const).map(key =>
        <div key={key} data-result={key}><dt>{t[key]}</dt><dd>{counts[key]}</dd></div>
      )}
    </dl>}
  </section>
}
