export type Bag = Record<string, unknown>
export const obj = (v: unknown): Bag => v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Bag : {}
const list = (v: unknown): unknown[] => Array.isArray(v) ? v.slice(0, 512) : []
const member = (v: unknown, allowed: readonly string[]) => typeof v === 'string' && allowed.includes(v) ? v : undefined
const num = (x: unknown, max = 86400000) => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0 && x <= max ? x : undefined
const code = (x: unknown) => num(x, 599) && Number(x) >= 100 ? Number(x) : undefined
const date = (v: unknown) => typeof v === 'string' && /^\d{4}-\d\d-\d\dT/.test(v) && Number.isFinite(Date.parse(v)) ? new Date(v).toISOString() : undefined
const bool = (v: unknown) => typeof v === 'boolean' ? v : undefined
const version = (v: unknown) => typeof v === 'string' && /^\d{1,2}\.\d{1,2}\.\d{1,3}(?:-web)?$/.test(v) ? v : 'unknown'
const names = {
 'system.readiness':'设备与安装','network.config':'网络目标与环境','system.proxy':'Windows 系统代理','claude.auth_status':'Claude Code 登录状态',
 'anthropic.access':'官方接口（无密钥）','anthropic.authenticated':'主动鉴权','claude.doctor':'Claude doctor','dns.consistency':'DNS 逐路径检查',
 'route.consistency':'出口与代理','egress.ip_type':'出口运营商资料','tls.integrity':'TLS 校验','websocket.access':'WebSocket 握手',
 'browser.region_profile':'浏览器设置','browser.settings':'浏览器设置','route.web_probe':'浏览器出口','route.public_fallback':'公开出口查询',
 'tls.web_probe':'浏览器 TLS','websocket.public':'公共 WebSocket','websocket.web_probe':'Probe WebSocket','dns.web_probe':'Probe DNS',
 'anthropic.web_access':'官方服务浏览器请求','local.proxy.web_limit':'系统代理配置','local.ca.web_limit':'系统证书','local.claude.web_limit':'Claude Code 安装',
}
const checkIds: string[] = Object.keys(names)
export function checkName(v: string) { return names[v as keyof typeof names] || '其他检查' }
export const routeNames = ['direct','environment','windows-system','system','public-fallback','web-probe','browser-probe','browser','probe','browser-public']
const families = ['A','AAAA']
const resolvers = ['system','cloudflare','google','quad9']
const statuses = ['pass','warn','fail','unknown']
const stages = ['dns','tcp','proxy_tls','tls','first_byte']
const errors = ['invalid_request_error','authentication_error','billing_error','permission_error','not_found_error','rate_limit_error','request_too_large','api_error','overloaded_error','timeout_error','conflict_error','gateway_timeout','service_unavailable_error']
const detailCodes = ['enforced_spend_limit_reached','credit_balance_too_low','organization_spend_limit_reached','spend_limit_exceeded','spend_limit_reached','workspace_spend_limit_reached','monthly_spend_limit_reached','usage_tier_spend_limit_reached','tier_spend_cap_reached','contract_spend_limit_reached','insufficient_quota','rate_limit_exceeded']
const notices = ['account_disabled','organization_paused']
export interface ErrorObservation { source:'user_import'; status_code?:number; error_type?:string; error_code?:string; retry_after_seconds?:number; retry_after_date?:string; account_notice?:string }
function retry(v: unknown): {retry_after_seconds?:number;retry_after_date?:string} {
 if (typeof v === 'number' || typeof v === 'string' && /^\d{1,10}$/.test(v.trim())) return {retry_after_seconds:num(Number(v), 2147483647)}
 if (typeof v === 'string' && /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(v.trim()) && Number.isFinite(Date.parse(v))) return {retry_after_date:new Date(v).toISOString()}
 return {}
}
function normalizeError(v: unknown): ErrorObservation | undefined {
 const o=obj(v)
 const result: ErrorObservation={source:'user_import',status_code:code(o.status_code),error_type:member(o.error_type,errors),error_code:member(o.error_code,detailCodes),retry_after_seconds:num(o.retry_after_seconds,2147483647),retry_after_date:date(o.retry_after_date),account_notice:member(o.account_notice,notices)}
 return Object.entries(result).some(([k,v])=>k!=='source' && v!==undefined)?result:undefined
}
export function parseError(input: string): ErrorObservation {
 if(input.length>65536) throw Error('报错超过 64 KiB，请选择含状态码或错误类型的片段。')
 let j:Bag={}
 try {j=obj(JSON.parse(input))} catch { /* CLI 和终端也会返回纯文本。 */ }
 const e=obj(j.error)
 const headers=obj(j.headers)
 const header=Object.entries(headers).find(([k])=>k.toLowerCase()==='retry-after')?.[1]
 const statusText=input.match(/(?:\bHTTP(?:\/[\d.]+)?\s+|\b(?:API\s+error|status(?:_code|code)?|error)\s*["':= ]+\s*)([1-5]\d{2})\b/i)?.[1] ?? input.trim().match(/^([45]\d{2})(?:\s|:|$)/)?.[1]
 const errorType=member(e.type??j.error_type, errors)??errors.find(k=>new RegExp('\\b'+k+'\\b').test(input))
 const errorCode=member(obj(e.details).error_code??e.code??j.error_code,detailCodes)??detailCodes.find(k=>new RegExp('\\b'+k+'\\b').test(input))
 const message=typeof e.message==='string'?e.message:typeof j.message==='string'?j.message:input
 const sentences=message.toLowerCase().split(/[.!?。！？\n]/).filter(s=>!/(?:\b(?:if|unless|maybe|might|whether|not|never|may|could|would|example|when|previously)\b|如果|若|是否|未被|没有|并未|并非|可能|曾经|示例)/.test(s))
 const has=(re:RegExp)=>sentences.some(sentence=>re.test(sentence))
 const notice=has(/(?:your|this|the) (?:organization|organisation) (?:is|has been) (?:paused|on hold)\b|组织(?:已被|已|被)暂停/)?'organization_paused':has(/(?:your|this|the) account (?:is|has been|was) (?:disabled|suspended|deactivated)\b|(?:您的|你的|此)?账号(?:已被|已|被)(?:停用|暂停|禁用)/)?'account_disabled':undefined
 const result=normalizeError({status_code:Number(j.status_code??j.status??statusText),error_type:errorType,error_code:errorCode,account_notice:notice,...retry(header??input.match(/(?:^|\n)\s*retry-after\s*:\s*([^\r\n]+)/i)?.[1])})
 if(!result) throw Error('未识别出 HTTP 状态、官方错误类型、Retry-After 或明确的停用通知。')
 return result
}
const stageStates=['ok','pending','observed','pass','completed','success','failed','fail','error','not_run','not_observed','not_applicable','via_proxy','reused','timeout','unknown','skipped','not_started','partial','proxy_side','unobserved','cancelled']
const decisions=['ok','redirect','unknown','rate_or_quota_limit','authentication_required','permission_denied','forbidden','rate_limited','rate_limit','quota_exhausted','quota_or_rate_limit','legal_restriction','unavailable_for_legal_reasons','overloaded','not_found','reachable','success','failed','limited','server_error','client_error','authentication_error','permission_error','request_error','http_response','unauthorized']
function attempts(v:unknown): Bag {
 const result:Bag={}
 for(const [key,value] of Object.entries(obj(v))) {
  const alias=key==='wss://ws.postman-echo.com/raw'?'postman':key==='wss://echo.websocket.events/'?'echo':key
  if(!['root','models-no-key','models','messages','model-request','models-authenticated','messages-authenticated','postman','echo','probe'].includes(alias)) continue
  result[alias]=attempt(value)
 }
 return result
}
function attempt(v:unknown):Bag {
 const a=obj(v), phases:Bag={}
 for(const name of stages) {
  const s=obj(obj(a.stages)[name])
  if(Object.keys(s).length) phases[name]={state:member(s.state,stageStates),ms:num(s.ms),reason:member(s.reason,stageReasons)}
 }
 const timing=retry(a.retry_after)
 const proxy=member(a.proxy,['direct','unknown','proxied'])??(typeof a.proxy==='string'&&a.proxy?'proxied':undefined)
 return {status:code(a.status),proxy_connect_status:code(a.proxy_connect_status),ok:bool(a.ok),duration_ms:num(a.duration_ms),proxy,interpretation:member(a.interpretation,decisions),failure_stage:member(a.failure_stage,[...stages,'proxy','http','request','transport','response','timeout','websocket']),stages:phases,error_type:member(a.error_type,errors),error_code:member(a.error_code,detailCodes),error:member(a.error,['请求已取消','证书已过期或尚未生效','证书校验失败','DNS 解析失败','请求超时']),certificate_verified:bool(a.certificate_verified),certificate_expires:date(a.certificate_expires),not_attempted:bool(a.not_attempted),retry_after_seconds:num(a.retry_after_seconds,2147483647)??timing.retry_after_seconds,retry_after_date:date(a.retry_after_date)??timing.retry_after_date}
}
const stageReasons=['proxy_dns','remote_dns','connection_reused','literal_ip','not_observed','proxy_side','no_event','not_started','timeout','cancelled','blocked','certificate_error','proxy_resolution_failed']
function row(v:unknown) {
 const r=obj(v)
 return {route:member(r.route,routeNames),resolver:member(r.resolver,resolvers),record_type:member(r.record_type,families),status:member(r.status,['answered','no_records','timeout','error','not_run','cancelled']),duration_ms:num(r.duration_ms),answer_count:Array.isArray(r.answers)?r.answers.length:num(r.answer_count),comparison:member(r.comparison,['overlap','different','unavailable'])}
}
function evidence(v:unknown, depth=0):Bag {
 const e=obj(v), out:Bag={}
 for(const name of ['logged_in','pac_configured','auto_detect','enabled','manual_server_configured','bypass_configured','probe_observed','handshake','handshake_ok','not_attempted','certificate_verified']) if(typeof e[name]==='boolean') out[name]=e[name]
 if(Array.isArray(e.rows)) out.rows=e.rows.slice(0,128).map(row)
 if(e.attempts) out.attempts=attempts(e.attempts)
 if(e.status!==undefined && code(e.status)) out.status=code(e.status)
 if(e.stages || e.failure_stage || e.error_type || e.retry_after || e.certificate_expires || e.interpretation) Object.assign(out,attempt(e))
 if(e.route) out.route=member(e.route,routeNames)
 if(depth===0) for (const id of ['anthropic.access','tls.integrity','websocket.access']) for(const r of routeNames) {
  const key=id+'.'+r, sub=obj(e[key])
  if(Object.keys(sub).length) out[key]={status:member(sub.status,statuses),duration_ms:num(sub.duration_ms),observed:bool(sub.observed),evidence:evidence(sub.evidence,depth+1)}
 }
 return out
}
export function project(input: unknown, imported?:ErrorObservation|null) {
 const r=obj(input)
 if(!Array.isArray(r.checks)) throw Error('文件缺少检查列表，请选择本工具导出的报告。')
 if(r.checks.length>512) throw Error('检查项过多。')
 return {schema_version:'2.0.0',tool_version:version(r.tool_version),generated_at:date(r.generated_at),duration_ms:num(r.duration_ms),routes:list(r.routes).map(v=>{const a=obj(v);return {name:member(a.name,routeNames)??'other',websocket:member(a.websocket,statuses)??'unknown',http_status:code(a.http_status)}}),checks:r.checks.map(v=>{const c=obj(v);return {id:member(c.id,checkIds)??'other',status:member(c.status,statuses)??'unknown',observed:bool(c.observed),duration_ms:num(c.duration_ms),evidence:evidence(c.evidence)}}),imported_error:normalizeError(imported === undefined?r.imported_error:imported)}
}
export type SafeReport=ReturnType<typeof project>
const safeEsc=(s:string)=>s.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]!))
export const statusNames:Record<string,string>={pass:'已观察',warn:'需留意 / 部分完成',fail:'失败',unknown:'未确定'}
export function reportHTML(report:SafeReport) {
 const data=JSON.stringify(report,null,2), escape=safeEsc
 const checks=report.checks.map(c=>'<details><summary>'+escape(checkName(c.id))+' · '+escape(statusNames[c.status])+'</summary><pre>'+escape(JSON.stringify(c.evidence,null,2))+'</pre></details>').join('')
 const imported=report.imported_error?'<h2>用户导入</h2><pre>'+escape(JSON.stringify(report.imported_error,null,2))+'</pre>':''
 return '<!DOCTYPE html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\';style-src \'unsafe-inline\'"><title>Claude 环境检测 · 分享报告</title><style>body{font:16px/1.6 system-ui;max-width:60rem;margin:4vh auto;padding:1rem}details{padding:.6rem 0;border-bottom:1px solid #ccc}summary{cursor:pointer}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>Claude 环境检测</h1><p>'+escape(report.generated_at??'时间未知')+' · '+report.checks.length+' 项检查</p>'+checks+imported+'<script type="application/json" id="cec-report">'+data.replace(/</g,'\\u003c')+'</script></html>'
}
export function openReport(text:string):SafeReport {
 if(text.length>2*1024*1024) throw Error('报告超过 2 MiB。')
 const input=text.trim()
 const contents=input.startsWith('<')?input.match(/<script type="application\/json" id="cec-report">([\s\S]*?)<\/script>/)?.[1]:input
 if(!contents) throw Error('请选择本工具的 JSON 或新版 HTML 报告。')
 let value:unknown
 try {value=JSON.parse(contents)}catch{throw Error('报告 JSON 格式不完整。')}
 const r=obj(value)
 if(typeof r.schema_version!=='string'&&typeof r.tool_version!=='string') throw Error('文件缺少报告版本。')
 return project(r)
}
