import {useEffect, useState} from 'react'

export type Assessment = 'corroborated' | 'single-source' | 'unresolved'

export interface Observation {
  event_id: string
  evidence_id: string
  host: string
  source: string
  locator: string
  kind: string
  object: string
  details: Record<string, unknown>
  raw_time: string | number | null
  utc: string | null
  precision: string
  time_meaning: string
  clock_offset_ms: number
}
export interface Finding {
  finding_id: string
  action: string
  host: string
  peer: string
  object: string
  utc: string | null
  precision: string
  assessment: Assessment
  rationale: string
  rule_version: string
  event_ids: string[]
  conflicts: string[]
}
export interface Evidence {
  evidence_id: string
  host: string
  source: string
  status: 'verified' | 'omitted'
  read: number
  accepted: number
  skipped: number
  skip_reasons: Record<string,number>
  rejected: number
  collected_at: string
  clock_offset_ms: number
  path: string
  sha256: string
}
interface Comparison {
  omitted: string
  matched: number
  same_second: number
  unresolved: number
  false_positives: number
  lost_actions: string[]
  gained_actions: string[]
  unresolved_claims: string[]
}
interface Evaluation {
  total: number
  matched: number
  same_second: number
  precision: number | null
  recovery: number | null
  missed: string[]
  false_positives: string[]
  unresolved: string[]
  technique_coverage: number | null
  unsupported_techniques: string[]
  evaluated_at: string
  tolerance_seconds: number
  comparisons: Comparison[]
}
export interface CaseData {
  case_id: string
  title: string
  run_id: string
  omitted: string[]
  evidence: Evidence[]
  event_count: number
  first_utc: string | null
  last_utc: string | null
  findings: Finding[]
  evaluation: Evaluation | null
}
export type Page = {items: Observation[], total: number}
export type View = 'Timeline' | 'Findings' | 'Evidence' | 'Evaluation'
export type Selection = {finding: Finding, event?: string} | {finding?: undefined, event: string}
export const initialFilters = {q: '', host: '', source: '', assessment: '', start: '', end: ''}
export type Filters = typeof initialFilters

export function searchParams(filters: Filters) {
  const qs = new URLSearchParams()
  for (const [name,value] of Object.entries(filters)) {
    if (!value) continue
    if (name === 'start' || name === 'end') {
      // Local datetime inputs represent UTC in this app. Never apply browser timezone offsets.
      const timestamp = value.length === 16 ? value + ':00' : value
      qs.set(name, timestamp + 'Z')
    } else qs.set(name,value)
  }
  return qs
}

type LoadState<T> = {url: string, data?: T, error?: string}
export function useJSON<T>(url: string) {
  const [response, setResponse] = useState<LoadState<T>>({url})
  useEffect(() => {
    if (!url) return
    const controller = new AbortController()
    fetch(url, {signal: controller.signal, cache:'no-store'})
      .then(async response => {
        if (!response.ok) {
          const json = await response.json().catch(() => ({}))
          throw new Error(typeof json.detail === 'string' ? json.detail : 'Request failed (' + response.status + ')')
        }
        return response.json()
      })
      .then(data => {if (!controller.signal.aborted) setResponse({url,data})})
      .catch(err => {if (!controller.signal.aborted) setResponse({url,error: String(err.message)})})
    return () => controller.abort()
  }, [url])
  return response.url === url ? response : {url} as LoadState<T>
}

export function label(input: string) {
  return input.replaceAll('_',' ').replace(/^./, c => c.toUpperCase())
}
export function clock(utc: string | null, precision = 'second') {
  if (!utc) return 'Undated'
  const t = utc.split('T')[1]?.replace(/Z$/, '') ?? utc
  switch (precision) {
    case 'day': return utc.slice(0,10)
    case 'hour': return t.slice(0,2) + 'h'
    case 'minute': return t.slice(0,5)
    case 'nanosecond':
    case 'microsecond': return t.slice(0,15)
    case 'millisecond': return t.slice(0,12)
    default: return t.slice(0,8)
  }
}
export function date(utc: string | null) {
  if (!utc) return 'Undated'
  return new Date(utc).toLocaleDateString('en-GB',{day:'2-digit', month:'short', year:'numeric', timeZone:'UTC'})
}
export function offsetLabel(value: number) {
  return (value > 0 ? '+' : '') + value + ' ms'
}
export function unique(values: string[]) {
  return [...new Set(values)].sort()
}
