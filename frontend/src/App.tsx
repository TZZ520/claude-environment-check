import {useMemo,useState,type Dispatch,type SetStateAction} from 'react'
import {Activity,ChevronDown,ChevronRight,Globe2,Languages,Moon,Network,Settings,ShieldAlert,Sun,Terminal} from 'lucide-react'
import {api} from './api'
import { OfficialServiceStatus } from './diagnostics/OfficialServiceStatus'
import { ScanStatusPanel } from './diagnostics/ScanStatusPanel'
import type {SafeReport} from './diagnostics/report'
import {DiagnosticWorkspace} from './diagnostics/Workspace'
import {dict,type Language} from './i18n'
import type{Check,Evidence,Report,Route,ScanOptions,Status}from'./types'

const initial:ScanOptions={profile:'all',probe_url:'',timeout_seconds:8,public_fallback:true,authenticated:false,api_key:'',model_request:false,run_doctor:false,language:'zh'}
type Copy = ReturnType<typeof dict>

const services = [
  'api.anthropic.com',
  'api64.ipify.org',
  'checkip.amazonaws.com',
  'icanhazip.com',
  'ifconfig.me',
  'ipwho.is',
  'cloudflare-dns.com',
  'dns.google',
  'dns.quad9.net',
  'ws.postman-echo.com',
  'echo.websocket.events',
]

function loadPreference(key: string, fallback: string) {
 try { return localStorage.getItem(key) || fallback } catch { return fallback }
}
function savePreference(key: string, value: string) {
 try { localStorage.setItem(key,value) } catch { /* 存储不可用时使用当前窗口的选择。 */ }
}

export default function App(){
 const [lang,setLang]=useState<Language>(()=>loadPreference('cec-language','zh')==='en'?'en':'zh')
 const [theme,setTheme]=useState(()=>loadPreference('cec-theme','dark')==='light'?'light':'dark')
 const [expert,setExpert]=useState(false)
 const [settings,setSettings]=useState(false)
 const [running,setRunning]=useState(false)
 const [loaded,setLoaded]=useState<SafeReport|null>(null)
 const [report,setReport]=useState<Report|null>(null)
 const [error,setError]=useState('')
 const [opts,setOpts]=useState<ScanOptions>({...initial,language:lang})
 const t=dict(lang)

 const setLanguage=(v:Language)=>{setLang(v);savePreference('cec-language',v);setOpts(o=>({...o,language:v}))}
 const setColor=(v:string)=>{setTheme(v);savePreference('cec-theme',v)}
 const run=async()=>{
  if(running)return
  setLoaded(null)
  setReport(null)
  setRunning(true)
  setError('')
  let timeoutId: number | undefined
  try{
   const limit=((Number(opts.timeout_seconds)||8)*4+20)*1000
   const timeoutMessage=lang==='zh'
    ? '检测超过 '+Math.round(limit/1000)+' 秒。可在设置中选择直连后重试。'
    : 'Scan exceeded '+Math.round(limit/1000)+' seconds. Retry with direct-only mode in settings.'
   const watchdog=new Promise<never>((_,reject)=>{timeoutId=window.setTimeout(()=>reject(new Error(timeoutMessage)),limit)})
   const raw=await Promise.race([api.scan({...opts,api_key:opts.authenticated?opts.api_key:''}),watchdog])
   setReport(normalizeReport(raw))
  }catch(e){
   const msg=e instanceof Error?e.message:String(e)
   setError(friendlyError(msg,lang));void api.logError(msg)
  }finally{
   window.clearTimeout(timeoutId)
   setRunning(false);setOpts(o=>({...o,api_key:''}))
  }
 }
 return <div className={'app '+theme} lang={lang==='zh'?'zh-CN':'en'}>
  <header className="app-header">
   <div className="brand"><div className="logo"><Activity size={20}/></div><strong>{t.app}</strong></div>
   <div className="header-actions">
    <button className="icon" title={t.language} onClick={()=>setLanguage(lang==='zh'?'en':'zh')}><Languages size={17}/><span>{t.language}</span></button>
    <button className="icon compact" aria-label={t.theme} title={t.theme} onClick={()=>setColor(theme==='dark'?'light':'dark')}>{theme==='dark'?<Sun size={17}/>:<Moon size={17}/>}</button>
    <button className="icon compact" aria-label={t.settings} title={t.settings} onClick={()=>setSettings(!settings)}><Settings size={17}/></button>
   </div>
  </header>
  <main>
   <ScanStatusPanel mode="desktop" report={loaded??report} viewingSaved={!!loaded} running={running} error={error} onScan={run} language={lang}/>
   <DiagnosticWorkspace key={report?.generated_at||"initial"} report={report} loaded={loaded} setLoaded={setLoaded} save={api.saveShare} openFile={api.openShare}/>
   <OfficialServiceStatus/>
   {!loaded&&report&&<details className="panel detail-panel"><summary>{t.deviceDetails}</summary><Dashboard report={report} expert={expert} setExpert={setExpert} t={t} lang={lang}/></details>}
  </main>
  {settings&&<SettingsPanel opts={opts} setOpts={setOpts} close={()=>setSettings(false)} t={t}/>}
  <footer>v0.3.2{!loaded&&report&&' · '+t.rules+' '+report.rules_version}</footer>
 </div>
}

function normalizeReport(raw:Report):Report{
 const r:any=raw||{}
 return {
  schema_version:String(r.schema_version||'unknown'),
  tool_version:String(r.tool_version||'unknown'),
  rules_version:String(r.rules_version||'unknown'),
  generated_at:String(r.generated_at||new Date().toISOString()),
  duration_ms:toNumber(r.duration_ms,0),
  platform:(r.platform&&typeof r.platform==='object')?r.platform:{},
  routes:array<Route>(r.routes).map(x=>({...x,websocket:normalizeStatus((x as any).websocket)})),
  checks:array<Check>(r.checks).map(x=>({...x,status:normalizeStatus((x as any).status),category:String((x as any).category||'system'),id:String((x as any).id||'unknown')})),

  coverage:clampScore(r.coverage),
  evidence:array<Evidence>(r.evidence),
  recommendations:array<string>(r.recommendations).map(String),
  privacy_redactions:array<string>(r.privacy_redactions).map(String),
  metadata:(r.metadata&&typeof r.metadata==='object')?r.metadata:undefined,
 }
}
function array<T>(v:unknown):T[]{return Array.isArray(v)?v as T[]:[]}
function toNumber(v:unknown,fallback:number){const n=Number(v);return Number.isFinite(n)?n:fallback}
function clampScore(v:unknown){return Math.max(0,Math.min(100,Math.round(toNumber(v,0))))}
function normalizeStatus(v:unknown):Status{return v==='pass'||v==='warn'||v==='fail'||v==='unknown'?v:'unknown'}

function Dashboard({report,expert,setExpert,t,lang}:{report:Report;expert:boolean;setExpert:(v:boolean)=>void;t:Copy;lang:Language}){
 const checks=array<Check>(report.checks)
 const routes=array<Route>(report.routes)
 const evidence=array<Evidence>(report.evidence)
 const recommendations=array<string>(report.recommendations)
 const groups=useMemo(()=>{const grouped:Record<string,Check[]>={};for(const c of checks)(grouped[c.category||'system']||=[]).push(c);return Object.entries(grouped).sort(([a],[b])=>categoryRank(a)-categoryRank(b)||a.localeCompare(b))},[checks])
 return <>
  <section className="score-grid">
   <Score value={report.coverage} label={t.coverage} hint={t.coverageHint}/>
   <div className="summary-card"><div className="summary-head"><Globe2 size={19}/><span>{safeDate(report.generated_at)}</span></div><b>{overall(report,t)}</b><p>{format(t.scanStats,{duration:(toNumber(report.duration_ms,0)/1000).toFixed(1),routes:routes.length,checks:checks.length})}</p><div className="legend"><i className="dot pass"/>{t.pass}<i className="dot warn"/>{t.warn}<i className="dot fail"/>{t.fail}<i className="dot unknown"/>{t.unknown}</div></div>
  </section>
  <DeviceProfile report={report} t={t} lang={lang}/>
  <section className="panel"><div className="panel-title"><div><Network size={19}/><h2>{lang==='zh'?'检测路径':'Scan routes'}</h2></div></div><RouteFlow report={report} t={t} lang={lang}/></section>
  <section className="panel"><div className="panel-title"><div><Terminal size={19}/><h2>{t.checks}</h2></div><div className="segmented"><button className={!expert?'active':''} onClick={()=>setExpert(false)}>{t.basic}</button><button className={expert?'active':''} onClick={()=>setExpert(true)}>{t.expert}</button></div></div>
   <div className="check-groups">{groups.length?groups.map(([name,items])=><CheckGroup key={name} name={friendlyCategory(name,lang)} checks={items} expert={expert} t={t} lang={lang}/>):<div className="empty-inline">{t.unknown}</div>}</div>
  </section>
  {(evidence.length>0||recommendations.length>0)&&<section className="two-column">
   <div className="panel"><div className="panel-title"><div><ShieldAlert size={19}/><h2>{t.evidence}</h2></div></div><div className="evidence-list">{evidence.map((e,i)=><div className="evidence" key={i}><span className={'confidence '+String(e.confidence||'low')}>{friendlyConfidence(String(e.confidence||'low'),lang)}</span><p>{friendlyEvidence(String(e.message||''),lang)}</p></div>)}</div></div>
   <div className="panel"><div className="panel-title"><div><Activity size={19}/><h2>{t.recommendations}</h2></div></div><ul className="recommendations">{recommendations.map((x,i)=><li key={i}>{friendlyRecommendation(String(x),lang)}</li>)}</ul></div>
  </section>}

 </>
}

function DeviceProfile({report,t,lang}:{report:Report;t:Copy;lang:Language}){
 const p=report.platform||{}
 const system=array<Check>(report.checks).find(c=>c.id==='system.readiness')
 const proxyEnv=p.proxy_env&&typeof p.proxy_env==='object'?Object.keys(p.proxy_env as Record<string,unknown>):[]
 const dns=array<string>((p as any).dns_servers)
 const userLang=array<string>((p as any).user_languages)
 const format=(p as any).format_settings&&typeof (p as any).format_settings==='object'?(p as any).format_settings as Record<string,unknown>:{}
 const title=lang==='zh'?'设备设置与安装情况':'Device settings and installation'
 const signals=[
  {label:lang==='zh'?'系统和处理器':'OS and CPU',value:joinKnown([p.os,p.architecture||p.arch])},
  {label:lang==='zh'?'时区和偏移':'Timezone and offset',value:joinKnown([p.timezone,p.utc_offset])},
  {label:lang==='zh'?'系统语言':'System language',value:joinKnown([p.locale,(p as any).system_locale,...userLang])},
  {label:lang==='zh'?'格式和代码页':'Formats and code page',value:textFormatValue(format,(p as any).code_page,lang)},
  {label:lang==='zh'?'代理设置':'Proxy settings',value:proxyEnv.length?proxyEnv.join(' / '):(p.system_proxy?lang==='zh'?'已配置系统代理':'System proxy configured':lang==='zh'?'未设置':'Unset')},
  {label:lang==='zh'?'DNS 服务器':'DNS servers',value:dns.length?dns.join(' / '):(lang==='zh'?'未读取到':'Unknown')},
  {label:'Claude Code',value:p.claude_version||p.claude_path||(lang==='zh'?'未找到可执行文件':'Executable not found')}
 ]
 return <section className="panel device-panel"><div className="panel-title"><h2>{title}</h2><StatusBadge value={system?.status||'unknown'} t={t}/></div><div className="device-grid">{signals.map(s=><div className="device-signal" key={s.label}><b>{s.label}</b><span title={String(s.value)}>{String(s.value||'—')}</span></div>)}</div></section>
}

function Score({value,label,hint}:{value:number;label:string;hint:string}) {
 const v=clampScore(value)
 return <div className="score-card"><div className="ring" style={{'--value':v*3.6+'deg'} as React.CSSProperties}><div><b>{v}</b><span>%</span></div></div><div><span>{label}</span><small>{hint}</small></div></div>
}

function RouteFlow({report,t,lang}:{report:Report;t:Copy;lang:Language}){
 const routes=array<Route>(report.routes)
 const checks=array<Check>(report.checks)
 const zh=lang==='zh'
 return <>
  <div className="device-grid">{routes.map((route,index)=><div className="device-signal" key={route.name+'-'+index}>
   <b>{route.name==='direct'?(zh?'直连检测':'Direct check'):route.name==='environment'?(zh?'环境变量代理检测':'Environment proxy check'):route.name==='windows-system'?(zh?'Windows 系统代理检测':'Windows system proxy check'):String(route.name||t.routeUnknown)}</b>
   <span>{zh?'Anthropic 目标代理选择：':'Proxy selection for Anthropic: '}{route.proxy?maskShort(String(route.proxy)):(zh?'未观察到代理':'No proxy observed')}</span>
   <span>{zh?'出口查询目标代理：':'Proxy for egress lookup: '}{route.egress_proxy?maskShort(String(route.egress_proxy)):(zh?'直连或未观察到':'Direct or not observed')}</span>
   <span>{zh?'查询返回地址：':'Address returned by lookup: '}{route.public_ip?String(route.public_ip)+(route.country_code?' · '+String(route.country_code):''):t.routeUnknown}</span>
   <small>{zh?'出口来源：':'Exit source: '}{route.source||t.routeUnknown}</small>
   <small>{zh?'地区与运营商：':'Country and network: '}{joinKnown([route.country,route.asn,route.organization])||t.routeUnknown}{route.geo_source?' · '+route.geo_source:''}{route.geo_error?' · '+route.geo_error:''}</small>
  </div>)}</div>
  <p className="panel-hint">{zh?'Anthropic 连通性为所选路径的汇总结果：':'Anthropic connectivity is aggregated across the selected routes: '}{statusText(checks.find(c=>c.id==='anthropic.access')?.status||'unknown',t)}{zh?'。请在下方展开各项证据。':'. Expand individual checks below for evidence.'}</p>
 </>
}

function CheckGroup({name,checks,expert,t,lang}:{name:string;checks:Check[];expert:boolean;t:Copy;lang:Language}){
 const[open,setOpen]=useState(true)
 const items=array<Check>(checks)
 const worst=items.some(c=>c.status==='fail')?'fail':items.some(c=>c.status==='warn')?'warn':items.some(c=>c.status==='unknown')?'unknown':'pass'
 return <div className="check-group"><button className="group-head" onClick={()=>setOpen(!open)}>{open?<ChevronDown/>:<ChevronRight/>}<b>{name}</b><StatusBadge value={worst} t={t}/><span>{items.length}</span></button>{open&&<div>{items.map((c,i)=><CheckRow key={c.id||i} check={c} expert={expert} t={t} lang={lang}/>)}</div>}</div>
}
function CheckRow({check,expert,t,lang}:{check:Check;expert:boolean;t:Copy;lang:Language}){
 const[open,setOpen]=useState(false)
 const details=expert||open
 const h=humanCheck(check,lang)
 const status=normalizeStatus(check.status)
 return <div className="check-row"><button className="check-main" onClick={()=>setOpen(!open)}><StatusBadge value={status} t={t}/><div><b>{h.title}</b></div><span className="meta">{check.duration_ms?check.duration_ms+' ms':''}</span>{open?<ChevronDown/>:<ChevronRight/>}</button>{details&&<div className="check-detail">{h.tech&&<p className="tech-note">{h.tech}</p>}{check.source&&<p><b>{t.source}:</b> {friendlySource(String(check.source),lang)}</p>}{check.summary&&<p><b>{t.rawResult}:</b> {friendlyRawSummary(String(check.summary),lang)}</p>}{check.remediation&&<p>{friendlyRecommendation(String(check.remediation),lang)}</p>}{check.evidence!==undefined&&<details><summary>{t.rawEvidence}</summary><pre>{JSON.stringify(check.evidence,null,2)}</pre></details>}</div>}</div>
}
function StatusBadge({value,t}:{value:Status;t:Copy}){const v=normalizeStatus(value);return <span className={'status '+v}><i/>{statusText(v,t)}</span>}
function statusText(value:Status,t:Copy){return t[normalizeStatus(value)]}

function SettingsPanel({opts,setOpts,close,t}:{opts:ScanOptions;setOpts:Dispatch<SetStateAction<ScanOptions>>;close:()=>void;t:Copy}){
 const patch=(v:Partial<ScanOptions>)=>setOpts(o=>({...o,...v}))
 return <div className="drawer-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)close()}}><aside className="drawer"><div className="drawer-head"><h2>{t.settings}</h2><button aria-label={t.close} onClick={close}>×</button></div><label>{t.profile}<select value={opts.profile} onChange={e=>patch({profile:e.target.value})}><option value="all">{t.all}</option><option value="direct">{t.direct}</option><option value="system-proxy">{t.proxy}</option></select></label><label>{t.probe}<input value={opts.probe_url} placeholder="https://probe.example.com" onChange={e=>patch({probe_url:e.target.value})}/></label><label>{t.timeout}<input type="number" min="3" max="30" value={opts.timeout_seconds} onChange={e=>patch({timeout_seconds:Number(e.target.value)})}/></label><Toggle label={t.fallback} checked={opts.public_fallback} change={v=>patch({public_fallback:v})}/><Toggle label={t.auth} checked={opts.authenticated} change={v=>patch({authenticated:v,model_request:v?opts.model_request:false})}/>{opts.authenticated&&<><label>{t.key}<input type="password" autoComplete="off" value={opts.api_key} onChange={e=>patch({api_key:e.target.value})}/></label><Toggle label={t.modelRequest} checked={opts.model_request} change={v=>patch({model_request:v})}/></>}<Toggle label={t.doctor} checked={opts.run_doctor} change={v=>patch({run_doctor:v})}/><details className="service-details"><summary>{t.servicesMayContact}</summary><ul>{services.map(service=><li key={service}>{service}</li>)}</ul></details><button className="primary full" onClick={close}>{t.done}</button></aside></div>
}
function Toggle({label,checked,change}:{label:string;checked:boolean;change:(v:boolean)=>void}){return <label className="toggle"><span>{label}</span><input type="checkbox" checked={checked} onChange={e=>change(e.target.checked)}/></label>}

function overall(r:Report,t:Copy){return r.checks.some(c=>c.status==='fail')?t.attention:t.finished}
function safeDate(s:string){const d=new Date(s);return Number.isNaN(d.getTime())?s:d.toLocaleString()}
function format(tpl:string,v:Record<string,string|number>){return tpl.replace(/\{(\w+)\}/g,(_,k)=>String(v[k]??''))}
function maskShort(s:string){return s.length>42?s.slice(0,39)+'…':s}
function categoryRank(name:string){const order:Record<string,number>={system:0,proxy:1,dns:2,network:3,tls:4,websocket:5};return order[name]??99}
function joinKnown(values:unknown[]){const out=values.map(v=>String(v||'').trim()).filter(Boolean);return out.length?out.join(' / '):'—'}
function textFormatValue(format:Record<string,unknown>,codePage:unknown,lang:Language){const parts=[format.decimal&&('decimal '+format.decimal),format.list&&('list '+format.list),format.date&&('date '+format.date),format.time&&('time '+format.time),codePage&&('codepage '+codePage)].filter(Boolean).map(String);return parts.length?parts.join(' / '):(lang==='zh'?'未读取到独立格式信息':'No separate format info read')}
function friendlyCategory(name:string,lang:Language){const zh:Record<string,string>={network:'能不能连到 Claude 服务',tls:'加密连接是否正常',proxy:'代理是否按预期工作',dns:'网址解析是否正常',system:'设备与安装',websocket:'实时连接能力'};const en:Record<string,string>={network:'Can reach Claude services',tls:'Encrypted connection health',proxy:'Proxy path behavior',dns:'Website lookup health',system:'Device and installation',websocket:'Realtime connection support'};return (lang==='zh'?zh:en)[name]||name}
function humanCheck(c:Check,lang:Language) {
 const methods:Record<string,[string,string,string,string]>={
  'claude.auth_status':['Claude Code 登录状态','Claude Code login','读取 claude auth status --json。','Reads claude auth status --json.'],
  'system.proxy':['Windows 系统代理','Windows system proxy','读取当前用户的手动代理、例外规则与 PAC 配置。','Reads proxy settings, bypass rules and PAC configuration.'],
  'network.config':['Claude Code 网络配置','Claude Code network configuration','读取目标 API 与当前进程的代理变量。','Reads the target API and proxy variables from this process.'],
  'network.certificates':['企业 CA 与客户端证书','Enterprise CA and client certificates','检查额外 CA、客户端证书有效期及私钥文件状态。','Checks the additional CA, certificate validity and private key file status.'],
  'anthropic.access':['Claude API 连接','Claude API connectivity','向 API 发起无密钥请求，按路径记录响应。','Records responses for unauthenticated requests on each route.'],
  'tls.integrity':['TLS 握手','TLS negotiation','记录握手阶段、证书校验和有效期。','Records handshake stages, certificate verification and expiration.'],
  'route.consistency':['网络出口','Network routes','比较各条路径观察到的公网出口。','Compares the public exits observed for each route.'],
  'egress.ip_type':['出口运营商','Network provider','查看查询服务返回的网络归属与 ASN。','Reads provider and ASN data returned by IP lookups.'],
  'dns.consistency':['DNS 解析','DNS resolution','分别查询系统和公开解析器的 A、AAAA 记录。','Queries system and public resolvers for A and AAAA records.'],
  'system.readiness':['系统与安装','System and installation','读取设备设置和 Claude Code 安装版本。','Reads device settings and the installed Claude Code version.'],
  'websocket.access':['WebSocket 连接','WebSocket connectivity','对配置的 Probe 或公开回显服务发起握手。','Tests a handshake with a configured probe or public echo service.'],
  'anthropic.authenticated':['API 密钥验证','API key verification','验证密钥对 models 接口的访问权限。','Checks the API key against the models endpoint.'],
  'claude.doctor':['Claude Code 内置检查','Claude Code doctor','运行 claude doctor 并记录诊断摘要。','Runs claude doctor and records a diagnostic summary.'],
 }
 const row=methods[c.id.split('.').slice(0,2).join('.')]
 return {title:row?row[lang==='zh'?0:1]:c.title||c.id,tech:row?row[lang==='zh'?2:3]:''}
}

function friendlyRawSummary(s:string,lang:Language){if(lang!=='zh')return s;return s.replace('Device-side signals match Mainland China','电脑侧信号匹配中国大陆环境').replace('target profile not met','不符合目标环境').replace('Target-like device signals; Claude Code executable was not found','电脑侧地区信号较符合目标环境，但没有找到 Claude Code 程序').replace('Target-like device signals and Claude Code executable found','电脑侧地区信号较符合目标环境，并且找到了 Claude Code 程序').replace('Endpoint reachable','官方接口可以连上').replace('No checks were run','没有运行检查').replace('System DNS works; DoH comparison unavailable','系统网址解析可用，但无法完成独立对比').replace('Supported OS; Claude Code executable was not found','系统支持，但没有找到 Claude Code 程序').replace('Supported OS and Claude Code executable found','系统支持，并且找到了 Claude Code 程序').replace('WebSocket handshake succeeded','实时连接握手成功').replace('All WebSocket handshake methods failed','所有实时连接测试方法都失败').replace('Direct and environment routes use different egress IPs','直连和代理使用了不同公网出口')}
function friendlyEvidence(s:string,lang:Language){if(lang!=='zh')return s;const map:Record<string,string>={'Device settings contain regional indicators; they do not establish physical location or account risk':'已读取系统语言、时区和代码页。','Current egress IP is not confirmed as residential/static':'当前出口 IP 没有被确认是住宅静态倾向。','Effective egress geolocates to Mainland China':'当前实际公网出口被识别为中国大陆。','Direct egress is in Mainland China while the routed egress differs':'直连出口在中国大陆，但代理/环境路径显示为另一个出口。','Anthropic endpoint returned an explicit region-related denial':'Claude 官方接口返回了明确和地区有关的拒绝。','Device-side signals match Mainland China target-risk profile':'电脑侧公开设置明显匹配中国大陆环境。','System timezone or UTC offset matches Mainland China common setting':'系统时区或时间偏移匹配中国大陆常见设置。','System language or region contains a Mainland Chinese marker':'系统语言或地区设置包含中国大陆标记。','System code page is 936 for Simplified Chinese/GBK':'系统代码页为 936，常见于简体中文/GBK 环境。','System timezone is commonly used in Mainland China':'系统时区常见于中国大陆。','System locale contains a Mainland Chinese marker':'系统语言设置包含中国大陆标记。'};return map[s]||s}
function friendlyRecommendation(s:string,lang:Language){if(lang!=='zh')return s;return s.replace('Review the reported connectivity and configuration checks; an HTTP error alone does not establish account risk or eligibility.','核对失败路径的状态码、错误类型和连接阶段。').replace('Review failed endpoint, DNS, certificate, proxy, and device-region checks before using Claude Code.','使用 Claude Code 前，建议先处理红色/黄色的连接、网址解析、证书、代理或电脑地区环境问题。').replace('Review failed endpoint, DNS, certificate, and proxy checks before using Claude Code.','使用 Claude Code 前，建议先处理红色/黄色的连接、网址解析、证书或代理问题。').replace("Review Anthropic's supported-location policy and keep device region, timezone, language, DNS, and proxy configuration consistent with your permitted environment.",'建议查看 Anthropic 官方支持地区政策，并保持电脑地区、时区、语言、DNS 和代理配置与你被允许的使用环境一致。').replace("Review Anthropic's supported-location policy and use only organization-approved network configurations.",'建议查看 Anthropic 官方支持地区政策，并只使用你所在组织允许的网络配置。').replace("Install Claude Code using Anthropic's official instructions.",'请按 Anthropic 官方说明安装 Claude Code。')}
function friendlySource(s:string,lang:Language){if(lang!=='zh')return s;return s.replace('system resolver + Cloudflare/Google/Quad9 DoH','系统自带网址解析 + 多个独立解析服务').replace('api.anthropic.com','Claude 官方接口').replace('ws.postman-echo.com + echo.websocket.events','多个公开实时连接测试服务')}
function friendlyConfidence(s:string,lang:Language){if(lang!=='zh')return s;return s==='high'?'可信度高':s==='medium'?'可信度中':s==='low'?'可信度低':s}
function friendlyError(e:string,lang:Language){if(lang!=='zh')return e;return e.replace('Error:','错误：').replace('Wails bridge is unavailable. Run the desktop application, not the source HTML directly.','桌面扫描服务未就绪，请重新打开桌面程序。')}
