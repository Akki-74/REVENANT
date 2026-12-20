import {lazy, Suspense, useEffect, useRef, useState} from 'react'
import {createRoot} from 'react-dom/client'
import {AlertCircle, ArrowRight, ChartColumn, ChevronRight, Database, Download, FileCheck, FolderOpen, Layers, ListFilter, LockKeyhole, Monitor, ScanLine, ShieldCheck, Timer} from 'lucide-react'
import '@fontsource-variable/inter/wght.css'
import '@fontsource/ibm-plex-mono/latin-400.css'
import './styles.css'
import {benchmarkCase, captureLocation, caseURL, caseLabel, clock, date, label, linkedObservation, offsetLabel, percentage, searchParams, timelineForRoute, timingCaption, unique, useJSON} from './model'
import type {CaseData, Page, Selection, TimelineState, View} from './model'
import {CopyId, Inspector, Status} from './Inspector'
import {PAGE_SIZE, Pagination, Timeline} from './Timeline'
import {CaseOrigin, CaseSwitcher} from './CaseLibrary'
import {BenchmarkView, Review} from './Benchmark'

const Experience = lazy(() => import('./Experience'))
const tabs: Record<View,typeof Layers> = {Timeline:ListFilter, Findings:ScanLine, Evidence:Database, Evaluation:ChartColumn}

type RejectionPage = {total:number, items:{evidence_id:string,locator:string,reason:string}[]}

function RejectedRecords() {
  const [offset,move] = useState(0)
  const {data,error} = useJSON<RejectionPage>('/api/rejections?offset='+offset+'&limit='+PAGE_SIZE)
  return <section className="panel rejections" aria-labelledby="rejected-title">
    <div className="panel-head">
      <h2 id="rejected-title"><AlertCircle size={17}/>Rejected records {data && <span className="count">{data.total}</span>}</h2>
      <span className="muted">Excluded from the timeline</span>
    </div>
    {error ? <p className="inset" role="alert">{error}</p> :
      !data ? <p className="inset muted" role="status">Loading rejected records…</p> :
      !data.items.length ? <p className="inset muted" role="status">No records on this page.</p> :
        <>
          <table aria-labelledby="rejected-title">
            <thead><tr><th scope="col">Evidence ID</th><th scope="col">Locator</th><th scope="col">Reason</th></tr></thead>
            <tbody>{data.items.map((row,index)=><tr key={offset+index}>
              <th scope="row" className="mono">{row.evidence_id}</th>
              <td className="mono">{row.locator}</td><td>{row.reason}</td>
            </tr>)}</tbody>
          </table>
          <Pagination offset={offset} count={data.items.length} total={data.total} move={move}/>
        </>}
    {offset>0 && (error || data?.items.length===0) && <button className="text-btn" onClick={()=>move(0)}>Return to first page</button>}
  </section>
}

function EvidenceView({data}: {data:CaseData}) {
  const total = (field: 'accepted'|'skipped'|'rejected') => data.evidence.reduce((sum,e)=>sum + (e[field] ?? 0),0)
  return <><section className="panel">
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
          {item.rejected > 0 && <><dt>Rejected</dt><dd>See Rejected records below for locations and reasons.</dd></>}
        </>}
        {!!item.transfers?.length && <><dt>Custody transfers</dt><dd>
          <ol className="transfers">{item.transfers.map((transfer,i)=><li key={i}>
            <time dateTime={transfer.at}>{transfer.at}</time>
            <div>From {transfer.from} to {transfer.to}</div>
            {transfer.note && <p>{transfer.note}</p>}
          </li>)}</ol>
        </dd></>}
      </dl>
    </details>)}
    <div className="inset muted">Observation window · UTC <span className="mono">{data.first_utc || 'Unknown'} → {data.last_utc || 'Unknown'}</span></div>
  </section>
    {total('rejected')>0 && <RejectedRecords/>}
    <CaseOrigin data={data}/></>
}

type ChannelPair = {
  event_id:string, action:string, pid:number, image:string, same_second:boolean,
  primary_utc:string, reference_utc:string, primary_locator:string, reference_locator:string,
  delta_microseconds:number
}

function ChannelComparison({check}: {check:NonNullable<CaseData['channel_check']>}) {
  const {data,error} = useJSON<{pairs:ChannelPair[]}>('/api/channel-check')
  const differences = data?.pairs.filter(pair=>!pair.same_second)
  return <section className="panel evaluation channels">
    <div className="panel-head">
      <h2><ChartColumn size={18}/>Channel comparison</h2>
      <span className="muted">Process starts and exits · {check.tolerance_ms.toLocaleString()} ms tolerance</span>
    </div>
    <div className="stats">
      <div><span>{check.primary}</span><b>{check.predicted.toLocaleString()}</b></div>
      <div><span>{check.reference}</span><b>{check.total.toLocaleString()}</b></div>
      <div><span>Matched pairs</span><b>{check.matched.toLocaleString()}</b></div>
      <div><span>Pairs in the same second</span><b>{check.same_second.toLocaleString()}</b></div>
    </div>
    <div className="summary-line">
      <strong>Unmatched records</strong>
      <span className="mono">{check.primary} · {check.unmatched_primary.toLocaleString()}</span>
      <span className="mono">{check.reference} · {check.unmatched_reference.toLocaleString()}</span>
    </div>
    <p className="summary-line muted">{check.description}</p>
    {error && <p role="alert" className="summary-line">{error}</p>}
    {differences && differences.length > 0 && <details className="boundary-pairs">
      <summary>Inspect {differences.length} pairs across UTC second boundaries</summary>
      <p className="muted">The difference is Sysmon action time minus Security log time, measured to microsecond precision. Select a process to inspect its Sysmon record.</p>
      <div className="table-wrap"><table>
        <thead><tr><th>Process · PID</th><th>Action</th><th>Sysmon · UTC</th><th>Security · UTC</th><th>Difference</th></tr></thead>
        <tbody>{differences.map(p=><tr key={p.event_id}>
          <td><a className="text-btn" href={'#workspace?view=Timeline&id='+encodeURIComponent(p.event_id)}>{p.image} · {p.pid}<ArrowRight size={13}/></a></td>
          <td>{label(p.action)}</td>
          <td>{p.primary_utc}<small>Record {p.primary_locator.split('#record=')[1]}</small></td>
          <td>{p.reference_utc}<small>Record {p.reference_locator.split('#record=')[1]}</small></td>
          <td>{(p.delta_microseconds/1000).toFixed(3)} ms</td>
        </tr>)}</tbody>
      </table></div>
    </details>}
    {data && <div className="summary-line"><a className="text-btn" href={caseURL('/api/channel-check')} download="channel-comparison.json">
      <Download size={15}/>Download all {data.pairs.length} pairs as JSON</a></div>}
  </section>
}

function EvaluationView({data}: {data:CaseData}) {
  const result = data.evaluation
  const comparison = data.channel_check && <ChannelComparison check={data.channel_check}/>
  const session = benchmarkCase(data)
  if (session && data.benchmark) return <>
    {comparison}
    <BenchmarkView report={data.benchmark} session={session} data={data}/>
  </>
  if (!result && comparison) return <>
    {comparison}
    <section className="panel summary-line">
      <strong>Not evaluated</strong>
      <span className="muted">The counts show agreement between logged observations. Scoring reconstruction accuracy requires independent labels.</span>
    </section>
  </>
  if (!result) return <section className="panel empty"><ChartColumn/><h3>Not evaluated</h3>Score this run against an answer key to see its results.</section>
  const interval = result.timing === 'interval'
  const reviewable = interval || data.kind === 'lab'
  const predicted = result.matched + result.false_positives.length
  return <>{comparison}<section className={'panel evaluation'+(reviewable?' benchmark':'')}>
    <div className="panel-head"><h2><FileCheck size={18}/>Evaluation</h2>
      <span className="muted">{result.total} reference actions · {date(result.evaluated_at)} · {clock(result.evaluated_at)} UTC</span>
    </div>
    <div className="stats">
      <div><span>{interval?'Interval matches':'Matched actions'}</span><b>{result.matched} / {result.total}</b></div>
      {interval ? <>
        <div><span>Recall</span><b>{percentage(result.total ? result.matched/result.total : null)}</b></div>
        <div><span>F1 score</span><b>{percentage(predicted+result.total ? 2*result.matched/(predicted+result.total) : null)}</b></div>
      </> : <>
        <div><span>Same second</span><b>{result.same_second}</b></div>
        <div><span>Same-second recovery</span><b>{percentage(result.recovery)}</b></div>
      </>}
      <div><span>Precision</span><b>{percentage(result.precision)}</b></div>
    </div>
    {result.comparisons?.length > 0 && <div className="inset"><h2>Source comparison</h2>
      <div className="table-wrap"><table>
        <thead><tr><th>Source omitted</th><th>Matched</th>{!interval && <th>Same second</th>}<th>False positives</th><th>Unresolved</th></tr></thead>
        <tbody>
          <tr><td>Current run</td><td>{result.matched}</td>{!interval && <td>{result.same_second}</td>}<td>{result.false_positives.length}</td><td>{result.unresolved.length}</td></tr>
          {result.comparisons.map(c=><tr key={c.omitted}><td>{label(c.omitted)}</td><td>{c.matched}</td>{!interval && <td>{c.same_second}</td>}<td>{c.false_positives}</td><td>{c.unresolved}</td></tr>)}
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
    {reviewable ? <Review result={result} findings={data.findings}/> : <>
    <div className="summary-line"><strong>ATT&amp;CK coverage</strong><span className="mono muted">{percentage(result.technique_coverage)}</span></div>
    {(['missed','false_positives','unresolved','unsupported_techniques'] as const).map(group =>
      <div key={group} className="summary-line"><strong>{label(group)} · {result[group].length}</strong>
        <span className="mono wrap muted">{result[group].join(', ') || 'None'}</span>
      </div>
    )}
    </>}
    <div className="inset muted">{timingCaption(result)}</div>
  </section></>
}

function CaseView({data,route,timeline,update}: {
  data:CaseData,route:string,timeline:TimelineState,update:(next:TimelineState)=>void
}) {
  const paramsIn = new URLSearchParams(route.split('?')[1])
  const initial = paramsIn.get('view') as View
  const view = Object.hasOwn(tabs, initial) ? initial : 'Timeline'
  const linkedEvent = linkedObservation(paramsIn)
  const {filters,offset} = timeline
  const [drawer,setDrawer] = useState(() =>
    window.matchMedia('(max-width: 1040px)').matches && (!!linkedEvent ||
      (view === 'Findings' && data.findings.some(f => f.finding_id === paramsIn.get('id')))))
  const dialog = useRef<HTMLDialogElement>(null)
  const first = data.findings.find(f=>f.finding_id === paramsIn.get('id')) ||
    data.findings.find(f=>f.action === 'file_save') || data.findings[0]
  const [selection,setSelection] = useState<Selection|null>(linkedEvent ? {event:linkedEvent} : first ? {finding:first} : null)
  const params = searchParams(filters)
  const pageParams = new URLSearchParams(params)
  pageParams.set('offset',String(offset))
  pageParams.set('limit',String(PAGE_SIZE))
  const invalidTime = filters.start && filters.end && Date.parse(filters.start+'Z') > Date.parse(filters.end+'Z')
  const {data:page,error} = useJSON<Page>(invalidTime || view !== 'Timeline' ? '' : '/api/events?' + pageParams)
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
    if (next === view) return
    const params = new URLSearchParams({view:next})
    if (next === 'Findings' && selection?.finding && view === 'Timeline') {
      params.set('id',selection.finding.finding_id)
    }
    location.hash = '#workspace?'+params
  }
  const inspector = <Inspector data={data} selection={selection} select={select} close={()=>setDrawer(false)}/>
  const isTimeline = view === 'Timeline'
  return <>
    <header><div className="shell bar">
      <a className="brand" href="#overview" title="Return to 3D overview"><img src="/mark.svg" width="32" height="32" alt=""/>REVENANT</a>
      <nav aria-label="Investigation">
        {(Object.keys(tabs) as View[]).map(name => {
          const Icon = tabs[name]
          return <button key={name} aria-current={name===view ? 'page':undefined} onClick={()=>changeView(name)}>
            <Icon size={16}/>{name}
          </button>
        })}
      </nav>
      <CaseSwitcher view={view}/>
      <div className="local inline"><LockKeyhole size={14}/>Local · Read only</div>
    </div></header>
    <main className="shell">
      <div className="heading">
        <div className="breadcrumb mono">
          <FolderOpen size={14}/>{data.case_id}<ChevronRight size={12}/>Run <CopyId value={data.run_id}/>
        </div>
        <h1>{data.title}</h1>
        {isTimeline && <a className="export" href={invalidTime ? undefined : caseURL('/api/export.csv?' + params)} aria-disabled={!!invalidTime}
          title="Export all matching observations across every page" download>
          <Download size={16}/>Export CSV</a>}
        {view === 'Findings' && data.findings.length > 0 && <a className="export" href={caseURL('/api/findings')} download="findings.json">
          <Download size={16}/>Export JSON</a>}
        <div className="meta">
          <span><Timer size={15}/>{date(data.first_utc)}{data.first_utc && ' · ' + clock(data.first_utc)}{data.last_utc && ' – ' + (date(data.first_utc)!==date(data.last_utc) ? date(data.last_utc)+' ' : '')+clock(data.last_utc)+' UTC'}</span>
          <span title={hosts.join(', ')}><Monitor size={15}/>{captureLocation(data.kind,hosts)}</span>
          <span><Layers size={15}/>{data.event_count.toLocaleString()} {data.event_count === 1 ? 'observation':'observations'}</span>
          <span className="ok"><ShieldCheck size={15}/>{verified.length} verified {verified.length === 1 ? 'input':'inputs'}</span>
          <span>{caseLabel(data)}</span>
        </div>
      </div>
      {(!!data.omitted.length || !!rejected) && <div className="warning"><AlertCircle size={15}/>
        {data.omitted.length > 0 && 'Omitted sources · ' + data.omitted.join(', ') + ' '}
        {rejected > 0 && rejected + ' rejected records'}
        <button className="text-btn" onClick={()=>changeView('Evidence')}>View evidence</button>
      </div>}
      {view === 'Evidence' ? <EvidenceView data={data}/> : view === 'Evaluation' ? <EvaluationView data={data}/> :
        view === 'Findings' && !data.findings.length ? <section className="panel empty">
          <ScanLine/><h3>No inferred actions</h3>
          <p>The reconstruction rules produced no findings for this run.</p>
          <button className="text-btn" onClick={()=>changeView('Timeline')}>Explore observations <ArrowRight size={15}/></button>
        </section> :
        <div className="layout">
          {isTimeline ? <Timeline data={data} page={page} error={invalidTime ? 'Start must be on or before end.' : error}
            filters={filters} change={next=>update({filters:next,offset:0})} offset={offset} move={next=>update({filters,offset:next})}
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
            </section>}
          {!drawer && inspector}
          <dialog aria-label="Inspector" ref={dialog} onCancel={()=>setDrawer(false)}>{drawer && inspector}</dialog>
        </div>}
    </main>
  </>
}

function App() {
  const {data,error} = useJSON<CaseData>('/api/case')
  const [route, setRoute] = useState(location.hash)
  const [timeline, setTimeline] = useState(()=>timelineForRoute(location.hash))
  useEffect(() => {
    const change = () => {
      const next = location.hash
      setTimeline(previous=>timelineForRoute(next,previous))
      setRoute(next)
      window.scrollTo(0,0)
    }
    window.addEventListener('hashchange', change)
    return () => window.removeEventListener('hashchange', change)
  }, [])
  if (data && route.startsWith('#workspace')) {
    return <CaseView key={route} data={data} route={route} timeline={timeline} update={setTimeline}/>
  }
  if (data) return <Suspense fallback={<div className="empty landing">Opening reconstruction…</div>}>
    <Experience data={data}/>
  </Suspense>
  return <div className="empty landing">
    <img width="50" src="/mark.svg" alt="REVENANT"/>
    {error ? <><h3>Couldn’t open case</h3>{error}<button className="text-btn" onClick={()=>location.reload()}>Try again</button>
      {new URLSearchParams(location.search).has('case') && <a className="text-btn" href="/#overview">Open default case</a>}</> : 'Opening case…'}
  </div>
}

createRoot(document.getElementById('root')!).render(<App/>)
