import assert from 'node:assert/strict'
import test from 'node:test'
import { openReport, parseError, project, reportHTML } from '../src/diagnostics/report.ts'

const secrets=['sk-ant-secret-fixture','192.168.99.77','internal-host.example','C:\\Users\\private-fixture','line-private']
const privateText=secrets.join(' ')
const sample={schema_version:'1.0.0',tool_version:'0.2.2',generated_at:'2026-11-30T01:02:03Z',platform:{locale:'zh-CN',timezone:'Asia/Shanghai',hostname:secrets[2]},region_exposure_score:99,compatibility_score:59,routes:[{name:'direct',public_ip:secrets[1]}],checks:[
 {id:'dns.consistency',status:'warn',summary:privateText,evidence:{rows:[{route:'direct',resolver:'google',record_type:'A',status:'timeout',error:privateText},{route:'direct',resolver:'google',record_type:'AAAA',status:'answered',answers:['2001:db8::1']}] }},
 {id:'anthropic.access',status:'warn',evidence:{'anthropic.access.windows-system':{status:'warn',evidence:{attempts:{root:{status:429,proxy:secrets[2],stages:{dns:{state:'proxy_side'},tls:{state:'failed',ms:5}},error:privateText,certificate_verified:false,retry_after:'45',error_type:'rate_limit_error',error_code:'enforced_spend_limit_reached',interpretation:'rate_or_quota_limit'}}}}}},
 {id:'websocket.access',status:'pass',evidence:{'websocket.access.direct':{status:'pass',evidence:{attempts:{'wss://ws.postman-echo.com/raw':{ok:true,status:101,duration_ms:24}}}}}},
 {id:'other-'+privateText,status:privateText,title:privateText,evidence:{foo:privateText}},
]}
test('HTTP 状态与服务商明确的额度类型分别保留',()=>{
 for(const n of [401,403,429,451,529])assert.equal(parseError('HTTP '+n).status_code,n)
 const structured=parseError(JSON.stringify({status:429,error:{type:'rate_limit_error',details:{error_code:'enforced_spend_limit_reached'}},headers:{'retry-after':'25',authorization:secrets[0]}}))
 assert.equal(structured.error_code,'enforced_spend_limit_reached');assert.equal(structured.retry_after_seconds,25)
 assert.equal(parseError('HTTP/2 429\nRetry-After: Tue, 01 Dec 2026 12:00:00 GMT').retry_after_date,'2026-12-01T12:00:00.000Z')
 assert.equal(parseError('HTTP 429').error_code,undefined)
})
test('仅明确的停用或暂停消息提供复核入口',()=>{
 assert.equal(parseError('Your account has been suspended.').account_notice,'account_disabled')
 assert.equal(parseError('Your organization is on hold').account_notice,'organization_paused')
 for(const example of ['Your account is not suspended','If your account is suspended, contact support.','如果您的账号已被停用，联系支持。','Your account might be disabled.'])assert.throws(()=>parseError(example))
})
test('分享 JSON 和 HTML 同样隐藏自由文本并保留网络子结果',()=>{
 const clean=project(sample,parseError('API Error: 429\nRetry-After: 0\n'+secrets[0]))
 const json=JSON.stringify(clean),html=reportHTML(clean)
 for(const secret of [...secrets,'2001:db8::1','region_exposure_score','compatibility_score'])for(const body of [json,html])assert.ok(!body.includes(secret),secret)
 for(const tok of ['proxy_side','rate_or_quota_limit','"failed"','enforced_spend_limit_reached','AAAA','timeout','"postman"'])assert.ok(json.includes(tok),tok)
 assert.equal(JSON.stringify(openReport(json)),json);assert.equal(JSON.stringify(openReport(html)),json)
 assert.equal(JSON.stringify(openReport(JSON.stringify(sample))),JSON.stringify(project(sample)))
})
test('拒绝畸形输入，不渲染导入文件的脚本',()=>{
 assert.throws(()=>openReport('<script>alert(1)</script>'));assert.throws(()=>openReport('{"checks":[]}'))
 assert.throws(()=>openReport('x'.repeat(2*1024*1024+1)));assert.throws(()=>parseError(secrets[0]))
})
