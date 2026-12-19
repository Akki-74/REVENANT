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
type CaseKind = 'synthetic' | 'public' | 'local'
export interface Catalog {
  active: string
  cases: {
    slug: string
    case_id: string
    title: string
    event_count: number
    finding_count: number
    kind: CaseKind
    sources: string[]
  }[]
}
export interface CaseData {
  kind?: CaseKind
  channel_check?: {
    primary:string
    reference:string
    total:number
    predicted:number
    matched:number
    same_second:number
    unmatched_reference:number
    unmatched_primary:number
    tolerance_ms:number
    description:string
  } | null
  provenance?: {title:string, url:string, sha256:string, description:string}[]
  limitations?: string[]
  citation_sources: Record<string,string>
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

// Case changes reload the app. Hash navigation within that case keeps the same query.
export function caseURL(path: string, search = location.search) {
  const slug = new URLSearchParams(search).get('case')
  if (!slug) return path
  const [endpoint, query] = path.split('?')
  const params = new URLSearchParams(query)
  params.set('case',slug)
  return endpoint + '?' + params
}

export function caseLink(slug: string, workspace: boolean) {
  return '/?' + new URLSearchParams({case:slug}) + (workspace ? '#workspace' : '#overview')
}

export function availableLayers(evidence: Evidence[], sources: string[]) {
  return sources.flatMap((source,index) =>
    evidence.some(e => e.source === source && e.status === 'verified') ? [index] : [])
}

// A long case gets a range control for random access and a small strip around the cursor.
export function replayWindow(total:number, index:number) {
  const compact = total > 20
  const start = compact ? Math.max(0,Math.min(total - 5,index - 2)) : 0
  return {compact, start, end:compact ? start + 5 : total}
}

export function caseLabel(data: CaseData) {
  if (data.kind === 'public') return 'Public dataset'
  if (data.kind === 'synthetic' || (!data.kind && data.case_id === 'RV-001')) return 'Synthetic case'
  return 'Local case'
}

export function provenanceLink(value:string) {
  try {
    const url = new URL(value)
    return ['https:', 'http:'].includes(url.protocol) ? url.href : null
  } catch {
    return null
  }
}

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
    fetch(caseURL(url), {signal: controller.signal, cache:'no-store'})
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
