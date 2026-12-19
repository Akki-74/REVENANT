import assert from 'node:assert/strict'
import {test} from 'node:test'
import {elapsedMs} from '../src/model.ts'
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
  for (const path of ['/api/case','/api/events/ev-22','/api/events?offset=25','/api/export.csv?q=a%2Bb','/api/findings']) {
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
