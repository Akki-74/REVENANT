import {useEffect, useRef, useState} from 'react'
import {createRoot} from 'react-dom/client'
import {AlertCircle, ArrowRight, ChartColumn, ChevronRight, Database, Download, FileCheck, FolderOpen, Layers, ListFilter, LockKeyhole, Monitor, ScanLine, ShieldCheck, Timer} from 'lucide-react'
import '@fontsource-variable/inter/wght.css'
import '@fontsource/ibm-plex-mono/latin-400.css'
import './styles.css'
import {clock, date, initialFilters, label, offsetLabel, searchParams, unique, useJSON} from './model'
import type {CaseData, Page, Selection, View} from './model'
import {CopyId, Inspector, Status} from './Inspector'
import {PAGE_SIZE, Timeline} from './Timeline'

const tabs: Record<View,typeof Layers> = {Timeline:ListFilter, Findings:ScanLine, Evidence:Database, Evaluation:ChartColumn}

function EvidenceView({data}: {data:CaseData}) {
  const total = (field: 'accepted'|'skipped'|'rejected') => data.evidence.reduce((sum,e)=>sum + (e[field] ?? 0),0)
  return <section className="panel">
    <div className="panel-head"><h2><ShieldCheck size={18}/>Evidence manifest<span className="count">{data.evidence.length}</span></h2>
      <span className="muted">{total('accepted')} accepted · {total('skipped')} skipped · {total('rejected')} rejected</span>
    </div>
    {data.evidence.map(item => <details className="manifest" key={item.evidence_id}>
      <summary><ChevronRight size={15}/><span className="inline"><span className={'dot ' + item.source}/>{label(item.source)}</span>
        <strong className="mono">{item.host}</strong><span className="mono muted file">{item.path}</span>
        <span className="muted">{item.read ?? 0} read</span>
        <span className={'status ' + (item.status === 'verified' ? 'corroborated' : 'unresolved')}>{label(item.status)}</span></summary>
      <dl>
        <dt>Evidence ID</dt><dd>{item.evidence_id}</dd>
        <dt>Path</dt><dd>{item.path}</dd>
        <dt>Collected</dt><dd>{item.collected_at}</dd>
        <dt>Correction</dt><dd>{offsetLabel(item.clock_offset_ms)}</dd>
        <dt>SHA-256</dt><dd>{item.sha256}</dd>
        {item.status !== 'omitted' && <><dt>Input</dt><dd>{item.accepted} accepted · {item.skipped} skipped · {item.rejected} rejected</dd>
          {item.skipped > 0 && <><dt>Skipped</dt><dd>{Object.entries(item.skip_reasons).map(([name,n])=>label(name)+' · '+n).join(', ')}</dd></>}
          {item.rejected > 0 && <><dt>Rejected</dt><dd>See rejections.jsonl for individual record locations and reasons.</dd></>}
        </>}
      </dl>
    </details>)}
    <div className="inset muted">Observation window · UTC <span className="mono">{data.first_utc || 'Unknown'} → {data.last_utc || 'Unknown'}</span></div>
  </section>
}

function EvaluationView({data}: {data:CaseData}) {
  const result = data.evaluation
  if (!result) return <section className="panel empty"><ChartColumn/><h3>Not evaluated</h3>Score this run against an answer key to see its results.</section>
  const percentage = (v:number|null) => v === null ? 'N/A' : Number((v*100).toFixed(2)) + '%'
  return <section className="panel evaluation">
    <div className="panel-head"><h2><FileCheck size={18}/>Evaluation</h2>
      <span className="muted">{result.total} reference actions · {date(result.evaluated_at)} · {clock(result.evaluated_at)} UTC</span>
    </div>
    <div className="stats">
      <div><span>Matched actions</span><b>{result.matched} / {result.total}</b></div>
      <div><span>Same second</span><b>{result.same_second}</b></div>
      <div><span>Same-second recovery</span><b>{percentage(result.recovery)}</b></div>
      <div><span>Precision</span><b>{percentage(result.precision)}</b></div>
    </div>
    {result.comparisons?.length > 0 && <div className="inset"><h2>Source comparison</h2>
      <div className="table-wrap"><table>
        <thead><tr><th>Source omitted</th><th>Matched</th><th>Same second</th><th>False positives</th><th>Unresolved</th></tr></thead>
        <tbody>
          <tr><td>Current run</td><td>{result.matched}</td><td>{result.same_second}</td><td>{result.false_positives.length}</td><td>{result.unresolved.length}</td></tr>
          {result.comparisons.map(c=><tr key={c.omitted}><td>{label(c.omitted)}</td><td>{c.matched}</td><td>{c.same_second}</td><td>{c.false_positives}</td><td>{c.unresolved}</td></tr>)}
        </tbody>
      </table></div>
      {result.comparisons.map(c => <div key={c.omitted} className="comparison">
        <strong>Without {c.omitted}</strong>
        {c.lost_actions.length > 0 && <span>Lost actions · {c.lost_actions.join(', ')}</span>}
        {c.gained_actions.length > 0 && <span>Gained actions · {c.gained_actions.join(', ')}</span>}
        {c.unresolved_claims.length > 0 && <span>Unresolved · {c.unresolved_claims.join(', ')}</span>}
        {!c.lost_actions.length && !c.gained_actions.length && !c.unresolved_claims.length && <span>Same recovered actions, no unresolved claims</span>}
      </div>)}
    </div>}
    <div className="summary-line"><strong>ATT&amp;CK coverage</strong><span className="mono muted">{percentage(result.technique_coverage)}</span></div>
    {(['missed','false_positives','unresolved','unsupported_techniques'] as const).map(group =>
      <div key={group} className="summary-line"><strong>{label(group)} · {result[group].length}</strong>
        <span className="mono wrap muted">{result[group].join(', ') || 'None'}</span>
      </div>
    )}
    <div className="inset muted">Matching allows a {result.tolerance_seconds}-second difference. Same-second recovery requires the same UTC calendar second.</div>
  </section>
}

function CaseView({data}: {data:CaseData}) {
  const [view,setView] = useState<View>('Timeline')
  const [filters,setFilters] = useState(initialFilters)
  const [offset,setOffset] = useState(0)
  const [drawer,setDrawer] = useState(false)
  const dialog = useRef<HTMLDialogElement>(null)
  const first = data.findings.find(f=>f.action === 'file_save') || data.findings[0]
  const [selection,setSelection] = useState<Selection|null>(first ? {finding:first} : null)
  const params = searchParams(filters)
  const pageParams = new URLSearchParams(params)
  pageParams.set('offset',String(offset))
  pageParams.set('limit',String(PAGE_SIZE))
  const invalidTime = filters.start && filters.end && Date.parse(filters.start+'Z') > Date.parse(filters.end+'Z')
  const {data:page,error} = useJSON<Page>(invalidTime ? '' : '/api/events?' + pageParams)
  const verified = data.evidence.filter(e=>e.status === 'verified')
  const hosts = unique(verified.map(e=>e.host))
  const rejected = data.evidence.reduce((n,e)=>n + (e.rejected || 0),0)

  useEffect(() => {
    document.title = data.title + ' · REVENANT'
    const wide = window.matchMedia('(min-width: 1041px)')
    const closeDrawer = () => { if (wide.matches) setDrawer(false) }
    wide.addEventListener('change',closeDrawer)
    return () => wide.removeEventListener('change',closeDrawer)
  }, [data.title])
  useEffect(() => {
    if (drawer) dialog.current?.showModal()
    else dialog.current?.close()
  },[drawer])
  function select(item: Selection) {
    setSelection(item)
    if (window.matchMedia('(max-width: 1040px)').matches) setDrawer(true)
  }
  function changeView(next: View) {
    setView(next)
    if (next === 'Findings' && first && !selection?.finding) setSelection({finding:first})
  }
  const inspector = <Inspector data={data} selection={selection} select={select} close={()=>setDrawer(false)}/>
  const isTimeline = view === 'Timeline'
  return <>
    <header><div className="shell bar">
      <div className="brand"><img src="/mark.svg" width="32" height="32" alt=""/>REVENANT</div>
      <nav aria-label="Investigation">
        {(Object.keys(tabs) as View[]).map(name => {
          const Icon = tabs[name]
          return <button key={name} aria-current={name===view ? 'page':undefined} onClick={()=>changeView(name)}>
            <Icon size={16}/>{name}
          </button>
        })}
      </nav>
      <div className="local inline"><LockKeyhole size={14}/>Local · Read only</div>
    </div></header>
    <main className="shell">
      <div className="heading">
        <div className="breadcrumb mono">
          <FolderOpen size={14}/>{data.case_id}<ChevronRight size={12}/>Run <CopyId value={data.run_id}/>
        </div>
        <h1>{data.title}</h1>
        {isTimeline && <a className="export" href={invalidTime ? undefined : '/api/export.csv?' + params} aria-disabled={!!invalidTime}
          title="Export all matching observations across every page" download>
          <Download size={16}/>Export CSV</a>}
        {view === 'Findings' && <a className="export" href="/api/findings" download="findings.json">
          <Download size={16}/>Export JSON</a>}
        <div className="meta">
          <span><Timer size={15}/>{date(data.first_utc)}{data.first_utc && ' · ' + clock(data.first_utc)}{data.last_utc && ' – ' + (date(data.first_utc)!==date(data.last_utc) ? date(data.last_utc)+' ' : '')+clock(data.last_utc)+' UTC'}</span>
          <span title={hosts.join(', ')}><Monitor size={15}/>{hosts.length} hosts</span>
          <span><Layers size={15}/>{data.event_count} observations</span>
          <span className="ok"><ShieldCheck size={15}/>{verified.length} verified inputs</span>
        </div>
      </div>
      {(!!data.omitted.length || !!rejected) && <div className="warning"><AlertCircle size={15}/>
        {data.omitted.length > 0 && 'Omitted sources · ' + data.omitted.join(', ') + ' '}
        {rejected > 0 && rejected + ' rejected records'}
        <button className="text-btn" onClick={()=>changeView('Evidence')}>View evidence</button>
      </div>}
      {view === 'Evidence' ? <EvidenceView data={data}/> : view === 'Evaluation' ? <EvaluationView data={data}/> :
        <div className="layout">
          {isTimeline ? <Timeline data={data} page={page} error={invalidTime ? 'Start must be on or before end.' : error}
            filters={filters} change={next=>{setFilters(next);setOffset(0)}} offset={offset} move={setOffset}
            selection={selection} select={select}/> :
            <section className="panel">
              <div className="panel-head"><h2>Inferred actions<span className="count">{data.findings.length}</span></h2>
                <span className="muted">All findings · UTC</span></div>
              {data.findings.map(f => <button className={'finding-row' + (selection?.finding?.finding_id === f.finding_id ? ' active':'')}
                key={f.finding_id} onClick={()=>select({finding:f})}>
                <span className="mono muted">{date(f.utc)}<br/>{clock(f.utc,f.precision)}</span>
                <span className="finding-name"><strong>{label(f.action)}</strong><span className="file mono muted">{f.object}</span></span>
                <span className="inline mono">{f.host}{f.peer && <><ArrowRight size={13}/>{f.peer}</>}</span>
                <Status value={f.assessment}/><ChevronRight size={15}/>
              </button>)}
              {!data.findings.length && <div className="empty">No findings in this run.</div>}
            </section>}
          {!drawer && inspector}
          <dialog aria-label="Inspector" ref={dialog} onCancel={()=>setDrawer(false)}>{drawer && inspector}</dialog>
        </div>}
    </main>
  </>
}

function App() {
  const {data,error} = useJSON<CaseData>('/api/case')
  if (data) return <CaseView data={data}/>
  return <div className="empty landing">
    <img width="50" src="/mark.svg" alt="REVENANT"/>
    {error ? <><h3>Couldn’t open case</h3>{error}<button className="text-btn" onClick={()=>location.reload()}>Try again</button></> : 'Opening case…'}
  </div>
}

createRoot(document.getElementById('root')!).render(<App/>)
