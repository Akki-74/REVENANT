import assert from 'node:assert/strict'
import {test} from 'node:test'
import {clock, date, initialFilters, searchParams} from '../src/model.ts'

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
