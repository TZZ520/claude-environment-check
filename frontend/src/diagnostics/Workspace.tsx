import { useRef, useState, type ChangeEvent } from 'react'
import { checkName, obj, parseError, project, openReport, reportHTML, responseExplanation, statusNames, type Bag, type ErrorObservation, type SafeReport } from './report'
import { references, verifiedOn } from './references'
import './workspace.css'

type Format='json'|'html'
type Saver=(format:Format,content:string)=>Promise<string>
const routeText:Record<string,string>={direct:'直连',environment:'环境变量代理','windows-system':'Windows 系统代理',system:'系统解析'}
const observationText:Record<string,string>={ok:'完成',failed:'失败',not_observed:'未观察到',proxy_side:'由代理解析',reused:'复用已有连接',pending:'未完成',answered:'有记录',no_records:'无记录',timeout:'超时',error:'错误',not_run:'未执行',overlap:'有相同记录',different:'记录不同',unavailable:'无法比较',authentication_required:'要求身份验证',forbidden:'访问被拒绝',not_found:'未找到资源',rate_or_quota_limit:'限流或额度限制',legal_restriction:'因法律原因不可用',overloaded:'服务过载',redirect:'重定向',server_error:'服务端错误',client_error:'请求错误',billing_required:'账单或付款问题',payload_too_large:'请求过大',upstream_timeout:'服务端处理超时'}
const stageText:Record<string,string>={dns:'DNS 解析',tcp:'TCP 连接',proxy_tls:'代理 TLS 握手',tls:'TLS 握手',first_byte:'首字节',http:'HTTP',proxy:'代理'}
const str=(v:unknown)=>typeof v==='string'||typeof v==='number'?String(v):''
const label=(v:unknown)=>observationText[str(v)]??str(v)
const routeLabel=(v:unknown)=>routeText[str(v)]??str(v)
const entries=(v:unknown)=>Object.entries(obj(v))
const ms=(v:unknown)=>typeof v==='number'?v+' ms':'—'
function download(format:Format, content:string) {
 const url=URL.createObjectURL(new Blob([content],{type:format==='json'?'application/json;charset=utf-8':'text/html;charset=utf-8'}))
 const a=document.createElement('a'); a.href=url; a.download='Claude环境检测-分享报告.'+format
 document.body.append(a);a.click();a.remove()
 window.setTimeout(()=>URL.revokeObjectURL(url),2000)
}
function DNSMatrix({rows}:{rows:unknown[]}) {
 return <div className="diag-scroll"><table><thead><tr>{['路径','解析服务','类型','结果','耗时','系统对照','返回记录'].map(t=><th key={t}>{t}</th>)}</tr></thead><tbody>{rows.map((raw,i)=>{
  const r=obj(raw);return <tr key={i}><td>{routeLabel(r.route)}</td><td>{str(r.resolver)}</td><td>{str(r.record_type)}</td><td>{label(r.status)}{r.error?<small>{str(r.error)}</small>:null}</td><td>{ms(r.duration_ms)}</td><td>{label(r.comparison)}</td><td>{Array.isArray(r.answers)?r.answers.map(str).join('、'):typeof r.answer_count==='number'?r.answer_count+' 条':'—'}</td></tr>
 })}</tbody></table></div>
}
function Attempts({values}:{values:Bag}) {
 return <div>{Object.entries(values).map(([k,raw])=>{
  const a=obj(raw)
  const explanation=responseExplanation(a.status,a.error_type,a.error_code,a.response_detail)
  return <div className="diag-attempt" key={k}><b>{str(a.target)||k}</b><div>{a.not_attempted?'未执行':a.status?'HTTP '+str(a.status):a.ok?'握手成功':'未取得 HTTP 状态'}{a.interpretation?' · '+label(a.interpretation):''}{a.failure_stage?' · 失败阶段 '+(stageText[str(a.failure_stage)]??str(a.failure_stage)):''}{a.duration_ms!==undefined?' · '+ms(a.duration_ms):''}</div>
   {a.proxy_connect_status!==undefined&&<small>代理 CONNECT　HTTP {str(a.proxy_connect_status)}</small>}{a.proxy?<small>目标代理　{str(a.proxy)}</small>:null}{a.error?<small>原因　{str(a.error)}</small>:null}
   {entries(a.stages).length>0&&<ul className="diag-stages">{entries(a.stages).map(([name,v])=>{const s=obj(v);return <li key={name}>{stageText[name]??name}　{label(s.state)}{s.ms!==undefined?' · '+ms(s.ms):''}{s.reason?' · '+str(s.reason):''}</li>})}</ul>}
   {a.certificate_verified!==undefined&&<small>证书校验　{a.certificate_verified?'通过':'未验证成功'}{a.certificate_expires?' · 到期 '+str(a.certificate_expires):''}</small>}
   {(a.error_type||a.error_code)?<small>响应错误　{[str(a.error_type),str(a.error_code)].filter(Boolean).join(' / ')}</small>:null}
   {explanation&&<small>{explanation}</small>}
   {typeof a.should_retry==='boolean'&&<small>x-should-retry　{a.should_retry?'服务建议重试':'服务建议停止重试'}</small>}
   {(a.retry_after!==undefined||a.retry_after_seconds!==undefined||a.retry_after_date!==undefined)&&<small>Retry-After　{str(a.retry_after)||str(a.retry_after_seconds)||str(a.retry_after_date)}</small>}
  </div>
 })}</div>
}
const certStateText:Record<string,string>={unset:'未配置',valid:'在有效期内',expired:'证书已过期',not_yet_valid:'证书尚未生效',mixed_validity:'证书有效期各异',invalid_pem:'无法解析 PEM 证书',partial_pem:'部分 PEM 内容无法解析',missing:'文件不存在',unreadable:'文件无法访问',unsafe_path:'路径不适合本机检查',size_limit:'超出读取上限',key_path:'与私钥路径相同，已跳过',present:'文件存在',empty:'文件为空',not_configured:'未配置',incomplete:'证书和私钥只配置了一项',both_configured:'证书和私钥路径均已配置'}
function CertificateEvidence({data}:{data:Bag}) {
 const describe=(value:unknown)=>certStateText[str(value)]??'未取得结果'
 return <div className="diag-attempt">
  {([['ca','附加 CA 证书'],['client_cert','客户端证书']] as const).map(([key,name])=><p key={key}>{name}　{describe(data[key+'_state'])}
   {typeof data[key+'_count']==='number'&&<small>已解析 {str(data[key+'_count'])} 张 · 过期 {str(data[key+'_expired'])||'0'} 张 · 尚未生效 {str(data[key+'_future'])||'0'} 张</small>}</p>)}
  <p>私钥文件　{describe(data.key_state)}</p><p>双向 TLS 配置　{describe(data.pair_state)}</p>
 </div>
}
function Evidence({data}:{data:Bag}) {
 const children=entries(data).filter(([k])=>/^(anthropic\.access|websocket\.access|tls\.integrity)\./.test(k))
 return <>
 {Array.isArray(data.rows)&&<DNSMatrix rows={data.rows}/>}
 {entries(data.attempts).length>0&&<Attempts values={obj(data.attempts)}/>}
 {data.status!==undefined && typeof data.status==='number'&&<Attempts values={{'请求':data}}/>}
 {data.scan_api_origin!==undefined&&<p>实际检测地址　{str(data.scan_api_origin)}</p>}
 {data.configured_api_origin!==undefined&&<p>当前进程配置地址　{str(data.configured_api_origin)||'未设置'}</p>}
 {typeof data.logged_in==='boolean'&&<p>Claude Code　{data.logged_in?'已登录':'未登录'}</p>}
 {typeof data.pac_configured==='boolean'&&<p>PAC 配置　{data.pac_configured?'已配置':'未配置'}</p>}
 {typeof data.auto_detect==='boolean'&&<p>代理自动发现　{data.auto_detect?'已开启':'未开启'}</p>}
 {children.map(([name,value])=>{const c=obj(value),route=name.substring(name.lastIndexOf('.')+1);return <div className="diag-route" key={name}><b>{routeLabel(route)} · {statusNames[str(c.status)]??'未确定'}</b>{c.summary?<p>{str(c.summary)}</p>:null}<Evidence data={obj(c.evidence)}/></div>})}
 </>
}
function Catalog(){
 const [search,setSearch]=useState('')
 const items=references.filter(r=>Object.values(r).join(' ').toLowerCase().includes(search.trim().toLowerCase()))
 return <details className="diag-library"><summary>检测项与参考来源</summary><label>检索来源或检查项<input type="search" aria-label="检索来源或检查项" value={search} onChange={e=>setSearch(e.target.value)} placeholder="如 DNS、代理、限流"/></label><small>核验日期　{verifiedOn}</small>{items.length===0&&<p>没有匹配的来源。</p>}
 <ul>{items.map(r=><li key={r.name}><a href={r.url} target="_blank" rel="noreferrer">{r.name}</a><b>{r.area}</b><p>{r.used}</p><small>{r.modes} · 检索词　{r.terms}</small></li>)}</ul></details>
}
function Imported({value}:{value:ErrorObservation}) {
 const explanation=responseExplanation(value.status_code,value.error_type,value.error_code,value.response_detail,value.stream_error)
 return <div className="diag-imported"><b>用户导入</b><p>{[value.status_code?'HTTP '+value.status_code:'',value.error_type,value.error_code,value.retry_after_seconds!==undefined?'Retry-After '+value.retry_after_seconds+' 秒':'',value.retry_after_date?'Retry-After '+value.retry_after_date:''].filter(Boolean).join(' · ')}</p>
 {value.stream_error&&<p>流式响应内收到 SSE 错误事件。</p>}
 {value.stop_reason==='refusal'&&<p>该次请求被模型拒绝（stop_reason = refusal）。 <a href="https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback" target="_blank" rel="noreferrer">查看官方停止原因说明</a></p>}
 {explanation&&<p>{explanation}</p>}
 {typeof value.should_retry==='boolean'&&<p>x-should-retry　{value.should_retry?'服务建议重试':'服务建议停止重试'}</p>}
 {(value.error_type||value.status_code||value.stream_error)&&<a href="https://platform.claude.com/docs/en/api/errors" target="_blank" rel="noreferrer">Claude API 错误说明</a>}
 {value.account_notice&&<p>{value.account_notice==='account_disabled'?'导入内容提及账号停用。使用受影响账号登录后可提交申诉。':'导入内容提及组织暂停。登录后可在对应组织选择 Request a review。'} <a href="https://support.claude.com/en/articles/8241253-safeguards-warnings-and-appeals" target="_blank" rel="noreferrer">查看官方复核说明</a></p>}</div>
}
export function DiagnosticWorkspace({report,save,openFile}:{report:unknown;save?:Saver;openFile?:()=>Promise<string>}){
 const [opening,setOpening]=useState(false)
 const [loaded,setLoaded]=useState<SafeReport|null>(null)
 const [imported,setImported]=useState<ErrorObservation|null>(null)
 const [fileError,setFileError]=useState<ErrorObservation|null>(null)
 const [notice,setNotice]=useState(''),[error,setError]=useState('')
 const text=useRef<HTMLTextAreaElement>(null),picker=useRef<HTMLInputElement>(null)
 const raw=obj(loaded??report), checks=Array.isArray(raw.checks)?raw.checks.map(obj):[]
 const hasReport=Boolean(loaded||report)
 const parsed=loaded?(fileError??loaded.imported_error):imported
 function clearMessages(){setNotice('');setError('')}
 function parse(){
  clearMessages()
  if(!text.current)return
  const raw=text.current.value;text.current.value=''
  try{const value=parseError(raw);if(loaded)setFileError(value);else setImported(value);setNotice('报错已解析，原文已清空。')}catch(e){setError((e as Error).message)}
 }
 function showReport(content:string){
  const next=openReport(content)
  setLoaded(next);setFileError(null);setNotice('已打开本地报告。')
 }
 function loadFailed(err:unknown){setError(err instanceof Error?err.message:String(err))}
 async function chooseReport(){
  if(!openFile){picker.current?.click();return}
  clearMessages();setOpening(true)
  try{
   const content=await openFile()
   if(content===''){setNotice('已取消打开。');return}
   showReport(content)
  }catch(err){loadFailed(err)}finally{setOpening(false)}
 }
 async function load(e:ChangeEvent<HTMLInputElement>){
  const f=e.target.files?.[0];e.target.value='';if(!f)return
  clearMessages()
  try{if(f.size>2*1024*1024)throw Error('报告超过 2 MiB。');showReport(await f.text())}catch(err){loadFailed(err)}
 }
 async function exportFile(format:Format){
  clearMessages()
  try{const projection=project(raw,parsed);const content=format==='json'?JSON.stringify(projection,null,2):reportHTML(projection)
   if(save){const file=await save(format,content);setNotice(file?'已保存 '+format.toUpperCase()+' 报告。':'已取消保存。')}
   else{download(format,content);setNotice('已生成 '+format.toUpperCase()+' 分享报告。')}
  }catch(e){setError(String(e instanceof Error?e.message:e))}
 }
 const sorted=[...checks].sort((a,b)=>['fail','warn','unknown','pass'].indexOf(str(a.status))-['fail','warn','unknown','pass'].indexOf(str(b.status)))
 return <section className="diag-workspace panel" aria-label="诊断工作区">
  <div className="diag-head"><h2>{loaded?'已打开的本地报告':'诊断结果'}</h2><button type="button" disabled={opening} onClick={()=>void chooseReport()}>打开报告</button>{loaded&&<button onClick={()=>{setLoaded(null);setFileError(null);clearMessages()}}>返回本次检测</button>}
   {!openFile&&<input hidden ref={picker} type="file" aria-label="选择本地报告" accept=".json,.html,application/json,text/html" onChange={load}/>}</div>
  {hasReport&&<><p>{raw.generated_at?new Date(str(raw.generated_at)).toLocaleString()+' · ':''}{checks.length} 项检查 · 失败 {checks.filter(c=>c.status==='fail').length} · 需留意 {checks.filter(c=>c.status==='warn').length} · 未确定 {checks.filter(c=>c.status==='unknown').length}</p>
  {sorted.map((c,i)=>{const status=str(c.status), title=checkName(str(c.id)), skipped=c.observed===false&&c.status==='unknown';return <details className={'diag-item '+status} key={str(c.id)+i}><summary><span>{title==='其他检查'?(str(c.title)||title):title}</span><b>{skipped?'无观测 / 未执行':statusNames[status]??'未确定'}</b></summary>
   {c.summary?<p>{str(c.summary)}</p>:null}{c.duration_ms!==undefined&&<small>耗时　{ms(c.duration_ms)}</small>}{c.id==='network.certificates'?<CertificateEvidence data={obj(c.evidence)}/>:<Evidence data={obj(c.evidence)}/>}
  </details>})}</>}
  <details className="diag-paste"><summary>导入实际报错</summary><label>粘贴 Claude 报错<textarea ref={text} maxLength={65536} autoComplete="off" spellCheck={false} placeholder="HTTP 状态、JSON 报错或已脱敏的 SSE 错误事件"/></label><button onClick={parse}>解析报错</button></details>
  {parsed&&<Imported value={parsed}/>}
  {hasReport&&<div className="diag-actions"><button onClick={()=>void exportFile('json')}>导出 JSON</button><button onClick={()=>void exportFile('html')}>导出 HTML</button><small>仅包含预定义诊断字段，隐藏地址和报错原文。</small></div>}
  <Catalog/>{notice&&<p role="status">{notice}</p>}{error&&<p className="error" role="alert">{error}</p>}
 </section>
}
