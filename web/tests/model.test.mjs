import assert from 'node:assert/strict'
import {test} from 'node:test'
import {elapsedMs, linkedObservation, pairedBaseline, scoreChange, timelineForRoute} from '../src/model.ts'
import {availableLayers, benchmarkCase, captureLocation, caseLabel, caseLink, caseURL, clock, date, initialFilters, percentage, provenanceLink, referenceTimestamp, replayWindow, searchParams, secondDifference, timingCaption} from '../src/model.ts'

test('elapsed time retains microseconds even across UTC second and date boundaries', () => {
  assert.equal(elapsedMs('2026-04-01T23:59:59.999999Z','2026-04-02T00:00:00.000001Z'),'-0.002 ms')
  assert.equal(elapsedMs('2026-04-02T00:00:00.250Z','2026-04-02T02:00:00.000400+02:00'),'+249.600 ms')
  assert.equal(elapsedMs(null,'2026-04-02T00:00:00Z'),'N/A')
})

test('loopback aliases identify endpoints on one machine only for lab captures', () => {
  assert.equal(captureLocation('lab',['CLIENT','SERVER']),'2 endpoints on one machine')
  assert.equal(captureLocation('public',['CLIENT','SERVER']),'2 hosts')
  assert.equal(captureLocation('synthetic',['WS01']),'1 host')
})

test('point labels keep subsecond precision when converted to UTC', () => {
  assert.equal(referenceTimestamp('2026-06-01T00:15:30.987654+01:00'),'2026-05-31T23:15:30.987654Z')
  assert.equal(referenceTimestamp('2026-06-01T00:15:30.1234567Z'),'2026-06-01T00:15:30.1234567Z')
  assert.equal(referenceTimestamp('2026-06-01T00:15:30-02:00'),'2026-06-01T02:15:30Z')
  assert.equal(referenceTimestamp(undefined),'Not recorded')
})

test('point matches display the scored calendar second difference', () => {
  const caption = timingCaption({tolerance_seconds:2})
  assert.match(caption,/drops fractional seconds/)
  assert.match(caption,/same UTC calendar second/)
  assert.equal(secondDifference(-1),'-1 s')
  assert.equal(secondDifference(0),'Same UTC second')
  assert.equal(secondDifference(2),'+2 s')
  assert.equal(secondDifference(null),'N/A')
})

test('interval labels convey measured windows and never imply an exact time', () => {
  const caption = timingCaption({timing:'interval',tolerance_seconds:null})
  assert.match(caption,/inside the recorded action interval/)
  assert.match(caption,/No extra tolerance/)
  assert.doesNotMatch(caption,/null|same.second/i)
  assert.match(timingCaption({tolerance_seconds:2}),/2 whole UTC seconds/)
})

test('benchmark scope belongs to the selected case and never falls back to a neighbor', () => {
  const benchmark = {cases:[{case_id:'A',scope:'First'},{case_id:'B',scope:'Second'}]}
  assert.equal(benchmarkCase({case_id:'B',benchmark}).scope,'Second')
  assert.equal(benchmarkCase({case_id:'C',benchmark}),undefined)
  assert.equal(benchmarkCase({case_id:'A'}),undefined)
  assert.equal(caseLabel({case_id:'A',kind:'lab'}),'Controlled capture')
  assert.equal(caseLink('session & 2',true,'Evaluation'),'/?case=session+%26+2#workspace?view=Evaluation')
  assert.equal(caseLink('session & 2',false,'Evaluation'),'/?case=session+%26+2#overview')
})

test('evaluation distinguishes empty denominators from zero and fractional scores', () => {
  assert.equal(percentage(null),'N/A')
  assert.equal(percentage(0),'0%')
  assert.equal(percentage(2/3),'66.67%')
  assert.equal(percentage(1),'100%')
})

test('launch comparison requires matching populations and follows case identity across reordered reports', () => {
  const a = {case_id:'A',session_id:'A1',metrics:{total:2,matched:1}}
  const b = {case_id:'B',session_id:'B1',metrics:{total:3,matched:3}}
  const report = {timing:'interval',case_count:2,overall:{total:5},cases:[a,b]}
  const original = {...a,metrics:{total:2,matched:2}}
  const baseline = {...report,cases:[b,original]}
  assert.deepEqual(pairedBaseline({...report,baseline},a),{session:original.metrics,overall:baseline.overall})
  assert.equal(pairedBaseline(report,a),undefined)
  for (const change of [{timing:'point'},{case_count:3},{overall:{total:6}},
    {cases:[a,a]},{cases:[a,{...b,session_id:'B2'}]},{cases:[a,{...b,metrics:{total:4}}]}]) {
    assert.equal(pairedBaseline({...report,baseline:{...baseline,...change}},a),undefined)
  }
})

test('rule changes use signed counts and percentage points with undefined rates left unscored', () => {
  assert.equal(scoreChange(5,2),'-3')
  assert.equal(scoreChange(1,3),'+2')
  assert.equal(scoreChange(3/7,3/4,true),'+32.14 pp')
  assert.equal(scoreChange(0.25,0,true),'-25 pp')
  assert.equal(scoreChange(1,1,true),'0 pp')
  assert.equal(scoreChange(null,0,true),'N/A')
  assert.equal(scoreChange(0,null,true),'N/A')
})

test('replay keeps the selected finding visible when jumping across 537 findings', () => {
  assert.deepEqual(replayWindow(5,3),{compact:false,start:0,end:5})
  for (let i=0;i<537;i++) {
    const {compact,start,end} = replayWindow(537,i)
    assert.ok(compact && start >= 0 && start <= i && i < end && end <= 537)
    assert.equal(end-start,5)
  }
})

test('requests and downloads keep filters within the selected case', () => {
  const search = '?case=WS+%26+FS&other=ignore'
  for (const path of ['/api/case','/api/events/ev-22','/api/events?offset=25','/api/export.csv?q=a%2Bb','/api/findings','/api/rejections?offset=25&limit=25']) {
    const [, query] = caseURL(path, search).split('?')
    const params = new URLSearchParams(query)
    assert.equal(params.get('case'),'WS & FS')
    assert.equal(params.has('other'),false)
    if (path.includes('export.csv')) assert.equal(params.get('q'),'a+b')
    if (path.includes('offset')) assert.equal(params.get('offset'),'25')
    assert.equal(caseURL(path,''),path)
  }
  assert.equal(caseLink('a&b',true),'/?case=a%26b#workspace')
  assert.equal(caseLink('a b',false),'/?case=a+b#overview')
})

test('a finding or citation opens without rewriting the in-memory timeline, page or export', () => {
  const saved = {filters:{...initialFilters,q:'private',host:'A',source:'windows',assessment:'single-source',
    start:'2026-01-23T12:34',end:'2026-01-23T18:45'},offset:25}
  const before = searchParams(saved.filters).toString()
  const event = 'ev-'+'a'.repeat(24)
  let timeline = saved
  for (const route of ['#workspace?view=Evaluation','#workspace?view=Findings&id=f-42',
    '#workspace?view=Timeline&id='+event,'#workspace?view=Timeline&q='+event,'#overview','#workspace']) {
    timeline = timelineForRoute(route,timeline)
    assert.equal(timeline,saved)
    assert.equal(searchParams(timeline.filters).toString(),before)
  }
  for (const key of ['id','q']) {
    assert.equal(linkedObservation(new URLSearchParams({view:'Timeline',[key]:event})),event)
    assert.equal(linkedObservation(new URLSearchParams({view:'Timeline',[key]:'private'})),undefined)
  }
  assert.equal(linkedObservation(new URLSearchParams({view:'Findings',id:event})),undefined)
  assert.deepEqual(timelineForRoute('#workspace?view=Timeline&q=private'),{filters:initialFilters,offset:0})
})

test('a source layer link resets pagination only when changing to a supported source', () => {
  const saved = {filters:{...initialFilters,host:'FS01',source:'disk'},offset:50}
  for (const source of ['disk','unknown']) {
    assert.equal(timelineForRoute('#workspace?view=Timeline&source='+source,saved),saved)
  }
  assert.deepEqual(timelineForRoute('#workspace?view=Timeline&source=network',saved),
    {filters:{...saved.filters,source:'network'},offset:0})
})

test('source availability and case kind reflect the selected manifest', () => {
  const ev = [{source:'windows',status:'omitted'},{source:'network',status:'verified'}]
  assert.deepEqual(availableLayers(ev,['windows','memory','network','disk']),[2])
  assert.equal(caseLabel({kind:'public',case_id:'RV-001'}),'Public dataset')
  assert.equal(caseLabel({case_id:'RV-001'}),'Synthetic case')
  assert.equal(caseLabel({kind:'local'}),'Local case')
})

test('provenance URLs require an absolute HTTP(S) link', () => {
  assert.equal(provenanceLink('https://example.org/data'),'https://example.org/data')
  for (const value of ['data:text/plain,bad','./file','javascript:void(0)','']) {
    assert.equal(provenanceLink(value),null)
  }
})

test('an empty search exports the full case', () => {
  assert.equal(searchParams(initialFilters).size, 0)
})

test('filters survive pagination and CSV uses the original selection', () => {
  const filters = {
    q: 'Budget & Plan.xlsx',
    host: 'WS01',
    source: 'windows',
    assessment: 'corroborated',
    start: '2026-11-12T09:12',
    end: '2026-11-12T09:13:31.150',
  }
  const csv = searchParams(filters)
  const page = new URLSearchParams(csv)
  page.set('offset','25')
  page.set('limit','25')
  assert.equal(csv.has('offset'),false)
  assert.equal(csv.has('limit'),false)
  assert.equal(page.get('q'),filters.q)
  assert.deepEqual(Object.fromEntries(csv),{
    ...filters,
    start: '2026-11-12T09:12:00Z',
    end: '2026-11-12T09:13:31.150Z',
  })
})

test('UTC dates stay in the reference day and clocks respect source precision', () => {
  const utc = '2026-11-12T23:59:59.180002Z'
  assert.equal(date(utc),'12 Nov 2026')
  assert.equal(clock(utc,'minute'),'23:59')
  assert.equal(clock(utc,'millisecond'),'23:59:59.180')
  assert.equal(clock(utc,'microsecond'),'23:59:59.180002')
  assert.equal(clock(null),'Undated')
})
