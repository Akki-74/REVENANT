import assert from 'node:assert/strict'
import {test} from 'node:test'
import {availableLayers, caseLabel, caseLink, caseURL, clock, date, initialFilters, provenanceLink, replayWindow, searchParams} from '../src/model.ts'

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
