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
 'system.readiness':'设备与安装','network.config':'网络目标与环境','network.certificates':'Claude Code 自定义证书','system.proxy':'Windows 系统代理','claude.auth_status':'Claude Code 登录状态',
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
const detailCodes = ['enforced_spend_limit_reached','credit_balance_too_low','organization_spend_limit_reached','spend_limit_exceeded','spend_limit_reached','workspace_spend_limit_reached','monthly_spend_limit_reached','usage_tier_spend_limit_reached','tier_spend_cap_reached','contract_spend_limit_reached','insufficient_quota','rate_limit_exceeded','ramp_limit_exceeded','request_body_too_large_after_decoding','claude_code_key_creator_not_member']
const responseDetails = ['organization_spend_limit','workspace_spend_limit','browser_origin_restricted']
const notices = ['account_disabled','organization_paused']
export interface ErrorObservation { source:'user_import'; status_code?:number; error_type?:string; error_code?:string; response_detail?:string; stream_error?:boolean; stop_reason?:'refusal'; should_retry?:boolean; retry_after_seconds?:number; retry_after_date?:string; account_notice?:string }
function retry(v: unknown): {retry_after_seconds?:number;retry_after_date?:string} {
 if (typeof v === 'number' || typeof v === 'string' && /^\d{1,10}$/.test(v.trim())) return {retry_after_seconds:num(Number(v), 2147483647)}
 if (typeof v === 'string' && /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/.test(v.trim()) && Number.isFinite(Date.parse(v))) return {retry_after_date:new Date(v).toISOString()}
 return {}
}
function normalizeError(v: unknown): ErrorObservation | undefined {
 const o=obj(v)
 const result: ErrorObservation={source:'user_import',status_code:code(o.status_code),error_type:member(o.error_type,errors),error_code:member(o.error_code,detailCodes),response_detail:member(o.response_detail,responseDetails),stream_error:o.stream_error===true?true:undefined,stop_reason:o.stop_reason==='refusal'?'refusal':undefined,should_retry:bool(o.should_retry),retry_after_seconds:num(o.retry_after_seconds,2147483647),retry_after_date:date(o.retry_after_date),account_notice:member(o.account_notice,notices)}
 return Object.entries(result).some(([k,v])=>k!=='source' && v!==undefined)?result:undefined
}
function jsonObject(text:string):Bag {
 try { return obj(JSON.parse(text)) } catch { return {} }
}
function errorEvent(input:string): Bag | undefined {
 for (const block of input.split(/\n\n+/)) {
  const lines=block.split('\n')
  if (!lines.some(line=>/^event: ?error$/.test(line))) continue
  const data=lines.filter(line=>line.startsWith('data:')).map(line=>line.slice(5).replace(/^ /,'')).join('\n')
  const envelope=jsonObject(data)
  if(envelope.type==='error' && typeof obj(envelope.error).type==='string') return envelope
 }
}
function documentedDetail(status:number|undefined, type:string|undefined, message:string) {
 if(status===400 && type==='invalid_request_error') {
  if(message.startsWith('You have reached your specified workspace API usage limits')) return 'workspace_spend_limit'
  if(message.startsWith('You have reached your specified API usage limits')) return 'organization_spend_limit'
 }
 if(status===401 && type==='authentication_error' && message.startsWith('CORS requests are not allowed for this Organization')) return 'browser_origin_restricted'
}
function accountNotice(message:string) {
 // 仅检查通知自身的开头，保留问号，避免把帮助文章、转述或举例当成本人通知。
 const text=message.trim().replace(/^HTTP(?:\/[\d.]+)?\s+[1-5]\d{2}(?:[ \t]+[\w -]+)?[ \t]*\n/i,'')
  .replace(/^(?:(?:API\s+)?error|错误)\s*[:：]\s*(?:[1-5]\d{2}\s*[:：-]?\s*)?/i,'').trim()
 const first=text.match(/^[^.!?。！？\n]+[.!?。！？]?/)?.[0]?.trim()??''
 if(!first||/[?？]|(?:吗|么|嘛)[。！]?$/.test(first)) return undefined
 const statement=first.replace(/[.!。！]$/,'').trim()
 const endEN='(?:\\s+(?:for|due to|because of|by|until)\\s+[^?;:“”"]+)?$'
 if(/\b(?:if|unless|maybe|might|whether|not|never|may|could|would|example|when|previously|but|restored|reactivated|reinstated)\b/i.test(statement)) return undefined
 if(new RegExp('^(?:your|this|the) (?:organization|organisation) (?:is|has been) (?:paused|on hold)'+endEN,'i').test(statement)) return 'organization_paused'
 if(new RegExp('^(?:your|this|the) account (?:is|has been|was) (?:disabled|suspended|deactivated)'+endEN,'i').test(statement)) return 'account_disabled'
 if(/^(?:您的|你的|此|本)?组织(?:已被|已|被)暂停$/.test(statement)) return 'organization_paused'
 if(/^(?:您的|你的|此|本)?(?:账号|账户|帐号)(?:已被|已|被)(?:停用|暂停|禁用)$/.test(statement)) return 'account_disabled'
 return undefined
}
export function parseError(input: string): ErrorObservation {
 if(input.length>65536) throw Error('报错超过 64 KiB，请选择含状态码或错误类型的片段。')
 const text=input.replace(/\r\n?/g,'\n').trim()
 const sseStart=text.search(/^(?:event|data):/m)
 const envelope=sseStart<0?undefined:errorEvent(text.slice(sseStart))
 const preamble=sseStart<0?text:text.slice(0,sseStart)
 const jsonStart=preamble.indexOf('{')
 const j=envelope??(jsonStart<0?{}:jsonObject(preamble.slice(jsonStart)))
 const hasJSON=Object.keys(j).length>0
 const e=obj(j.error), headers=obj(j.headers)
 const plain=jsonStart<0?preamble:preamble.slice(0,jsonStart)
 const header=(name:string)=>Object.entries(headers).find(([key])=>key.toLowerCase()===name)?.[1]??plain.match(new RegExp('^\\s*'+name+'\\s*:\\s*([^\\n]+)$','im'))?.[1]?.trim()
 const statusText=plain.match(/(?:\bHTTP(?:\/[\d.]+)?\s+|\b(?:API\s+error|status(?:_code|code)?|error)\s*["':= ]+\s*)([1-5]\d{2})\b/i)?.[1] ?? plain.trim().match(/^([45]\d{2})(?:\s|:|$)/)?.[1]
 const status=code(Number(sseStart<0?j.status_code??j.status??statusText:statusText))
 const legacyText=hasJSON||sseStart>=0?'':plain
 const errorType=member(e.type??j.error_type, errors)??errors.find(k=>new RegExp('\\b'+k+'\\b').test(legacyText))
 const errorCode=member(obj(e.details).error_code??e.code??j.error_code,detailCodes)??detailCodes.find(k=>new RegExp('\\b'+k+'\\b').test(legacyText))
 const message=typeof e.message==='string'?e.message:typeof j.message==='string'?j.message:legacyText
 const notice=accountNotice(message)
 const retryHint=header('x-should-retry')
 const stopReason=j.type==='message'&&j.stop_reason==='refusal'?'refusal':undefined
 const result=normalizeError({status_code:status,error_type:errorType,error_code:errorCode,response_detail:documentedDetail(status,errorType,message),stream_error:envelope?true:undefined,stop_reason:stopReason,should_retry:retryHint==='true'?true:retryHint==='false'?false:undefined,account_notice:notice,...retry(header('retry-after'))})
 if(!result) throw Error('未识别出 HTTP 状态、官方错误类型、Retry-After 或明确的停用通知。')
 return result
}
const stageStates=['ok','pending','observed','pass','completed','success','failed','fail','error','not_run','not_observed','not_applicable','via_proxy','reused','timeout','unknown','skipped','not_started','partial','proxy_side','unobserved','cancelled']
const decisions=['ok','redirect','unknown','rate_or_quota_limit','authentication_required','permission_denied','forbidden','rate_limited','rate_limit','quota_exhausted','quota_or_rate_limit','legal_restriction','unavailable_for_legal_reasons','overloaded','not_found','reachable','success','failed','limited','server_error','client_error','authentication_error','permission_error','request_error','http_response','unauthorized','billing_required','payload_too_large','upstream_timeout']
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
 return {status:code(a.status),proxy_connect_status:code(a.proxy_connect_status),ok:bool(a.ok),duration_ms:num(a.duration_ms),proxy,interpretation:member(a.interpretation,decisions),failure_stage:member(a.failure_stage,[...stages,'proxy','http','request','transport','response','timeout','websocket']),stages:phases,error_type:member(a.error_type,errors),error_code:member(a.error_code,detailCodes),response_detail:member(a.response_detail,responseDetails),should_retry:bool(a.should_retry),error:member(a.error,['请求已取消','证书已过期或尚未生效','证书校验失败','DNS 解析失败','请求超时']),certificate_verified:bool(a.certificate_verified),certificate_expires:date(a.certificate_expires),not_attempted:bool(a.not_attempted),retry_after_seconds:num(a.retry_after_seconds,2147483647)??timing.retry_after_seconds,retry_after_date:date(a.retry_after_date)??timing.retry_after_date}
}
const certificateStates=['unset','valid','expired','not_yet_valid','mixed_validity','invalid_pem','partial_pem','missing','unreadable','unsafe_path','size_limit','key_path']
function certificateEvidence(e:Bag):Bag {
 const result:Bag={
  ca_state:member(e.ca_state,certificateStates),client_cert_state:member(e.client_cert_state,certificateStates),
  key_state:member(e.key_state,['unset','present','empty','missing','unreadable','unsafe_path']),
  pair_state:member(e.pair_state,['not_configured','incomplete','both_configured']),
 }
 for(const key of ['ca_count','ca_expired','ca_future','client_cert_count','client_cert_expired','client_cert_future']) result[key]=num(e[key])
 return result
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
 if(e.stages || e.failure_stage || e.error_type || e.retry_after || typeof e.should_retry==='boolean' || e.certificate_expires || e.interpretation) Object.assign(out,attempt(e))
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
 return {schema_version:'2.0.0',tool_version:version(r.tool_version),generated_at:date(r.generated_at),duration_ms:num(r.duration_ms),routes:list(r.routes).map(v=>{const a=obj(v);return {name:member(a.name,routeNames)??'other',websocket:member(a.websocket,statuses)??'unknown',http_status:code(a.http_status)}}),checks:r.checks.map(v=>{const c=obj(v);return {id:member(c.id,checkIds)??'other',status:member(c.status,statuses)??'unknown',observed:bool(c.observed),duration_ms:num(c.duration_ms),evidence:c.id==='network.certificates'?certificateEvidence(obj(c.evidence)):evidence(c.evidence)}}),imported_error:normalizeError(imported === undefined?r.imported_error:imported)}
}
export function responseExplanation(status:unknown, type:unknown, detailCode:unknown, detail:unknown, stream=false):string {
 if(detail==='browser_origin_restricted') return '组织设置限制浏览器直接访问 API。'
 if(detail==='workspace_spend_limit') return '响应明确指出工作区达到自设支出上限。'
 if(detail==='organization_spend_limit') return '响应明确指出组织达到自设支出上限。'
 if(detailCode==='enforced_spend_limit_reached') return '响应明确指出组织达到用量等级的支出上限。'
 if(detailCode==='ramp_limit_exceeded') return '响应明确指出请求量增长触发限流。'
 if(detailCode==='claude_code_key_creator_not_member') return 'Claude Code 工作区密钥创建者已不属于组织或工作区。'
 if(detailCode==='request_body_too_large_after_decoding'||type==='request_too_large'||status===413) return '提交的数据超过接口请求大小限制。'
 if(type==='billing_error'||status===402) return '服务报告账单或付款问题，可在对应账单控制台核实。'
 if(type==='timeout_error'||status===504) return '服务端处理超时。'
 if(type==='overloaded_error'||status===529) return '服务暂时过载。'
 if(status===429&&!detailCode) return 'HTTP 429 的具体限流或额度原因待确认。'
 if(type==='rate_limit_error'&&!detailCode) return '响应使用 rate_limit_error 类型，具体触发原因待确认。'
 if(stream) return '流已开始，随后收到错误事件。'
 return ''
}
export type SafeReport=ReturnType<typeof project>
const safeEsc=(s:string)=>s.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]!))
export const statusNames:Record<string,string>={pass:'已观察',warn:'需留意 / 部分完成',fail:'失败',unknown:'未确定'}
export function countCheckStates(checks: readonly unknown[]) {
 const counts = {pass:0, warn:0, fail:0, unknown:0}
 for (const check of checks) {
  const status = obj(check).status
  if (status === 'pass' || status === 'warn' || status === 'fail') counts[status]++
  else counts.unknown++
 }
 return counts
}

export function reportHTML(report:SafeReport) {
 const escape = safeEsc
 const counts = countCheckStates(report.checks)
 const order = ['fail','warn','unknown','pass']
 const cards = (['pass','warn','fail','unknown'] as const).map(key =>
  '<div><dt>'+escape(statusNames[key])+'</dt><dd>'+counts[key]+'</dd></div>').join('')
 const checks = [...report.checks].sort((a,b)=>order.indexOf(a.status)-order.indexOf(b.status)).map(c=>
  '<details><summary>'+escape(checkName(c.id))+' · '+escape(statusNames[c.status])+'</summary><pre>'+escape(JSON.stringify(c.evidence,null,2))+'</pre></details>').join('')
 const obs=report.imported_error
 const imported=obs?'<h2>用户导入</h2><p>'+escape([obs.stream_error?'流式响应内收到 SSE 错误事件。':'',obs.stop_reason==='refusal'?'该次请求被模型拒绝。':'',responseExplanation(obs.status_code,obs.error_type,obs.error_code,obs.response_detail),obs.should_retry===false?'服务建议停止重试。':''].filter(Boolean).join(' '))+'</p><pre>'+escape(JSON.stringify(obs,null,2))+'</pre>':''
 const data=JSON.stringify(report,null,2).replace(/</g,'\\u003c')
 const style=':root{color-scheme:dark;background:#000;color:#fafafa;font:16px/1.6 system-ui,sans-serif}*{box-sizing:border-box}body{max-width:64rem;margin:auto;padding:clamp(1rem,4vw,3rem)}h1,h2,p{margin:.4rem 0}header{border-bottom:1px solid #484848;padding-bottom:1rem}dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(8rem,1fr));gap:.5rem;margin:1rem 0 0}dl div{padding:.65rem .8rem;border:1px solid #444;border-radius:.6rem}dt,time{color:#ccc}dd{font-size:1.6rem;margin:0}h2{font-size:1.15rem;margin-top:1.5rem}details{padding:.65rem 0;border-bottom:1px solid #383838}summary{cursor:pointer}summary:focus-visible{outline:2px solid currentColor}pre{white-space:pre-wrap;overflow-wrap:anywhere}'
 return '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\';style-src \'unsafe-inline\'"><title>Claude 环境检测 · 扫描报告</title><style>'+style+'</style></head><body><main><header><span>检测状态</span><h1>检测完成</h1><p>'+report.checks.length+' 项检查'+(report.generated_at?' · <time>'+escape(report.generated_at)+'</time>':'')+'</p><dl>'+cards+'</dl></header><h2>检测明细</h2>'+checks+imported+'</main><script type="application/json" id="cec-report">'+data+'</script></body></html>'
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
