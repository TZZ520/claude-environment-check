import test from 'node:test'
import assert from 'node:assert/strict'
import {parseServiceStatus} from '../src/diagnostics/serviceStatus.ts'

const page = {id:'tymt9n04zgry', updated_at:'2026-11-29T18:00:00Z'}
test('分别读取官方组件并保留未知项', () => {
  const result = parseServiceStatus({page, components:[
    {id:'rwppv331jlwc',status:'major_outage'},
    {id:'yyzkbfz2thpt',status:'operational'},
    {id:'other',status:'operational'},
  ]})
  assert.deepEqual(result.rows.map(r => r.label), ['运行正常','未知','大范围中断'])
  assert.equal(result.updatedAt,'2026-11-29T18:00:00.000Z')
})
test('新状态与无日期保持未知，来源结构不符时报告失败', () => {
  const result = parseServiceStatus({page:{...page,updated_at:'invalid'},components:[{id:'k8w3r06qmzrp',status:'toString'}]})
  assert(result.rows.every(r => r.label === '未知'))
  assert.equal(result.updatedAt, undefined)
  assert.throws(() => parseServiceStatus({page:{id:'other'},components:[]}))
  assert.throws(() => parseServiceStatus({page,components:{}}))
})
