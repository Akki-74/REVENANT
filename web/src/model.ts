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
  technique?: string
  technique_rule?: string
  technique_rationale?: string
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
  transfers?: {at:string, from:string, to:string, note?:string}[]
}
interface Comparison {
  omitted: string
  matched: number
  same_second: number | null
  unresolved: number
  false_positives: number
  lost_actions: string[]
  gained_actions: string[]
  unresolved_claims: string[]
}
interface Timing {
  timing?: string
  tolerance_seconds: number | null
}
interface Evaluation extends Timing {
  total: number
  matched: number
  same_second: number | null
  precision: number | null
  recovery: number | null
  missed: string[]
  false_positives: string[]
  unresolved: string[]
  technique_coverage: number | null
  unsupported_techniques: string[]
  evaluated_at: string
  comparisons: Comparison[]
  truth_sha256: string
  matches: {action_id:string, finding_id:string, delta_seconds:number|null, reference_utc?:string, start_utc?:string, end_utc?:string}[]
}
export interface Metrics {
  total: number
  predicted: number
  matched: number
  same_second: number | null
  false_positives: number
  missed: number
  unresolved: number
  precision: number | null
  recall: number | null
  f1: number | null
  recovery: number | null
}
export interface BenchmarkCase {
  case_id: string
  session_id: string
  label_source: string
  scope: string
  sources: string[]
  metrics: Metrics
  ablations: {omitted:string, metrics:Metrics}[]
}
export interface Benchmark extends Timing {
  case_count: number
  baseline?: Benchmark
  rule?: string
  retrospective?: boolean
  action_changes?: {session_id:string, retained:string[], lost:string[], gained:string[]}[]
  study_note?: string
  controls?: {total:number, false_saves:number, unresolved:number}
  by_action?: Record<string,{total:number, matched:number, same_second:number}>
  overall: Metrics
  cases: BenchmarkCase[]
  ablations: {omitted:string, case_count:number, baseline:Metrics, metrics:Metrics}[]
}
type CaseKind = 'synthetic' | 'public' | 'local' | 'lab'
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
  benchmark?: Benchmark | null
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
export type TimelineState = {filters:Filters, offset:number}

// Keep searches in the mounted case. A citation selects a record independently
// of the current page. Only explicit layer links request a change of source.
export function timelineForRoute(route:string, current:TimelineState={filters:initialFilters,offset:0}) {
  const params = new URLSearchParams(route.split('?')[1])
  const source = params.get('source')
  if (params.get('view') !== 'Timeline' || !source || !['windows','disk','memory','network'].includes(source)
      || source === current.filters.source) return current
  return {filters:{...current.filters,source},offset:0}
}

export function linkedObservation(params:URLSearchParams) {
  const id = params.get('id') || params.get('q') || ''
  return params.get('view') === 'Timeline' && /^ev-[a-f0-9]{24}$/.test(id) ? id : undefined
}

// Case changes reload the app. Hash navigation within that case keeps the same query.
export function caseURL(path: string, search = location.search) {
  const slug = new URLSearchParams(search).get('case')
  if (!slug) return path
  const [endpoint, query] = path.split('?')
  const params = new URLSearchParams(query)
  params.set('case',slug)
  return endpoint + '?' + params
}

export function caseLink(slug: string, workspace: boolean, view?: View) {
  const hash = workspace ? (view === 'Evaluation' ? '#workspace?view=Evaluation' : '#workspace') : '#overview'
  return '/?' + new URLSearchParams({case:slug}) + hash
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

export function caseLabel(data: Pick<CaseData,'kind'|'case_id'>) {
  if (data.kind === 'lab') return 'Controlled capture'
  if (data.kind === 'public') return 'Public dataset'
  if (data.kind === 'synthetic' || (!data.kind && data.case_id === 'RV-001')) return 'Synthetic case'
  return 'Local case'
}

export function captureLocation(kind:CaseData['kind'], hosts:string[]) {
  if (kind === 'lab') return hosts.length + (hosts.length===1?' endpoint':' endpoints') + ' on one machine'
  return hosts.length + (hosts.length===1?' host':' hosts')
}

export function benchmarkCase(data: Pick<CaseData,'case_id'|'benchmark'>) {
  return data.benchmark?.cases.find(entry=>entry.case_id === data.case_id)
}

export function pairedBaseline(report:Benchmark, session:BenchmarkCase) {
  const baseline = report.baseline
  if (!baseline || report.timing !== baseline.timing || report.case_count !== baseline.case_count ||
      report.overall.total !== baseline.overall.total) return
  const cases = new Map(baseline.cases.map(c=>[c.case_id,c]))
  if (cases.size !== report.case_count || !report.cases.every(c=>{
    const before = cases.get(c.case_id)
    return before?.session_id === c.session_id && before.metrics.total === c.metrics.total
  })) return
  const before = cases.get(session.case_id)
  if (before) return {session:before.metrics, overall:baseline.overall}
}

export function scoreChange(before:number|null, after:number|null, rate=false) {
  if (before === null || after === null) return 'N/A'
  const change = rate ? Number(((after-before)*100).toFixed(2)) : after-before
  return (change>0?'+':'')+change+(rate?' pp':'')
}

export function percentage(value:number|null) {
  return value === null ? 'N/A' : Number((value*100).toFixed(2)) + '%'
}

export function timingCaption({timing,tolerance_seconds}:Timing) {
  if (timing === 'interval') return 'A finding must fall inside the recorded action interval. No extra tolerance is applied. The labels do not establish the exact action time.'
  return 'Scoring drops fractional seconds from both UTC timestamps and allows a difference of up to '+tolerance_seconds+' whole UTC seconds. Same-second recovery counts only matches in the same UTC calendar second.'
}

export function secondDifference(delta:number|null) {
  if (delta === null) return 'N/A'
  if (delta === 0) return 'Same UTC second'
  return (delta>0?'+':'')+delta+' s'
}

// JS Date drops submillisecond digits. Keep the remaining three digits from the
// normalized UTC values so a tiny offset across midnight is still visible.
export function elapsedMs(finding?:string|null, reference?:string) {
  if(!finding || !reference) return 'N/A'
  const fraction = (text:string) => Number((text.match(/\.(\d+)/)?.[1] || '').padEnd(6,'0').slice(3,6))
  const us = (Date.parse(finding)-Date.parse(reference))*1000 + fraction(finding)-fraction(reference)
  if(!Number.isSafeInteger(us)) return 'N/A'
  return (us>0?'+':'')+(us/1000).toFixed(3)+' ms'
}

export function referenceTimestamp(value?:string) {
  if (!value) return 'Not recorded'
  if (value.endsWith('Z')) return value
  // Date supports only milliseconds. Convert the offset without losing the supplied fraction.
  const fraction = value.match(/\.\d+/)?.[0] || ''
  const utc = new Date(value.replace(fraction,'')).toISOString().slice(0,-5)
  return utc+fraction+'Z'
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
