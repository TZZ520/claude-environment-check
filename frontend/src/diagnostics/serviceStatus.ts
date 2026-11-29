export const statusEndpoint = 'https://status.claude.com/api/v2/summary.json'
const components = [
  { id: 'yyzkbfz2thpt', name: 'Claude Code' },
  { id: 'k8w3r06qmzrp', name: 'Claude API' },
  { id: 'rwppv331jlwc', name: 'claude.ai' },
]

const states = {
  operational: '运行正常',
  degraded_performance: '性能下降',
  partial_outage: '部分中断',
  major_outage: '大范围中断',
  under_maintenance: '维护中',
}
const record = (v: unknown): Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v) ? v as Record<string, unknown> : {}

export function parseServiceStatus(value: unknown) {
  const data = record(value)
  const page = record(data.page)
  if (page.id !== 'tymt9n04zgry' || !Array.isArray(data.components))
    throw new Error('官方状态页返回了无法识别的数据。')
  const rows = data.components.map(record)
  const updated = typeof page.updated_at === 'string' ? Date.parse(page.updated_at) : NaN
  return {
    updatedAt: Number.isFinite(updated) ? new Date(updated).toISOString() : undefined,
    rows: components.map(({id, name}) => {
      const state = rows.find(row => row.id === id)?.status
      const label = typeof state === 'string' && Object.prototype.hasOwnProperty.call(states, state)
        ? states[state as keyof typeof states] : '未知'
      return { name, label }
    }),
  }
}

export async function fetchServiceStatus(signal: AbortSignal) {
  const response = await fetch(statusEndpoint, {
    credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store', redirect: 'error', signal,
  })
  if (!response.ok) throw new Error('官方状态页返回 HTTP ' + response.status + '。')
  if (!response.body) throw new Error('官方状态页返回空响应。')
  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let text = ''
  let bytes = 0
  try {
    while (true) {
      const chunk = await reader.read()
      if (chunk.done) break
      bytes += chunk.value.length
      if (bytes > 1024 * 1024) {
        await reader.cancel()
        throw new Error('官方状态页响应超过读取上限。')
      }
      text += decoder.decode(chunk.value, {stream:true})
    }
  } finally {
    reader.releaseLock()
  }
  return parseServiceStatus(JSON.parse(text + decoder.decode()))
}
