import assert from 'node:assert/strict'
import {after, test} from 'node:test'
import {createElement} from 'react'
import {renderToStaticMarkup} from 'react-dom/server'
import {createServer} from 'vite'

// Render the actual TSX components without binding a port or requesting case data.
const vite = await createServer({configFile:false, appType:'custom',
  server:{middlewareMode:true, hmr:false, watch:null}, optimizeDeps:{noDiscovery:true}})
after(() => vite.close())
const {BenchmarkView} = await vite.ssrLoadModule('/src/Benchmark.tsx')
const {Inspector} = await vite.ssrLoadModule('/src/Inspector.tsx')
const render = (component, props) => renderToStaticMarkup(createElement(component, props))

test('retrospective and older comparisons display the correct rules and action IDs', () => {
  const metrics = {total:1, predicted:1, matched:1, missed:0, false_positives:0, unresolved:0,
    same_second:null, precision:1, recall:1, f1:1}
  const session = {case_id:'PUBLIC-S1', session_id:'S1', metrics, sources:['windows'],
    ablations:[], label_source:'Independent diary'}
  const baseline = {timing:'interval', case_count:1, cases:[session], overall:metrics, ablations:[]}
  const report = {...baseline, baseline}
  globalThis.location = {search:'?case=s1'}
  try {
    const legacy = render(BenchmarkView, {report, session, data:{}})
    assert.match(legacy, /launch-1/)
    assert.doesNotMatch(legacy, /episode-1/)
    const replay = render(BenchmarkView, {session, data:{}, report:{...report, retrospective:true,
      action_changes:[{session_id:'S1', retained:['s1-A01'], lost:[], gained:[]}]}})
    for (const text of ['Retrospective evaluation','intent-1','episode-1','s1-A01','three seconds']) {
      assert.ok(replay.includes(text),text)
    }
    assert.doesNotMatch(replay,/launch-1|Same-second recovery/)
  } finally {
    delete globalThis.location
  }
})

test('finding inspector keeps analyst text separate from the evidence rationale', () => {
  const item = {action:'document_open', host:'DESK', object:'sample.txt', finding_id:'f-test',
    assessment:'single-source', event_ids:[], conflicts:[], precision:'unknown', utc:null,
    rule_version:'1.0', rationale:'Source record'}
  const show = finding => render(Inspector,{selection:{finding},data:{}})
  assert.doesNotMatch(show(item),/Analyst attribution/)
  const mapped = show({...item, technique:'T0000', technique_rule:'example-1',
    technique_rationale:'Synthetic <text>'})
  assert.match(mapped, /Source record.*Analyst attribution.*T0000.*example-1.*Synthetic &lt;text&gt;/)
})
