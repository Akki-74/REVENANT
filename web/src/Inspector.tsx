import {ArrowLeft, ArrowRight, Check, ChevronRight, CircleAlert, CircleCheck, CircleDashed, Copy, FileSearch, Focus, Link2, X} from 'lucide-react'
import {useEffect, useRef, useState} from 'react'
import {clock, date, label, offsetLabel, useJSON} from './model'
import type {Assessment, CaseData, Finding, Observation, Selection} from './model'

export function Status({value}: {value: Assessment}) {
  const Icon = value === 'corroborated' ? CircleCheck : value === 'single-source' ? CircleDashed : CircleAlert
  return <span className={'status ' + value}><Icon size={14}/>{label(value)}</span>
}

function Citation({id, open}: {id: string, open: () => void}) {
  const {data, error} = useJSON<Observation>('/api/events/' + encodeURIComponent(id))
  return <button className="citation" onClick={open} title={id}>
    {data ? <>
      <span className={'dot ' + data.source}/>
      <span className="citation-text"><strong>{label(data.kind)}</strong>
        <span className="mono muted">{data.host} · {data.locator}</span>
      </span>
      <span className="mono muted">{clock(data.utc, data.precision)}</span></> :
      <span>{error || 'Opening citation…'}</span>}
    <ChevronRight size={15}/>
  </button>
}

function FindingDetails({item, select}: {item: Finding, select: (s: Selection) => void}) {
  const citations = (ids: string[], title: string) => <section className="references">
    <h4>{title}<span className="count">{ids.length}</span></h4>
    {ids.map(id => <Citation id={id} key={id} open={() => select({finding:item,event:id})}/>)}
  </section>
  return <>
    <div className="inset">
      <Status value={item.assessment}/>
      <h3>{label(item.action)}</h3>
      <div className="mono wrap object">{item.object}</div>
      <div className="route mono">{item.host}{item.peer && <><ArrowRight size={14}/>{item.peer}</>}</div>
      <p className="reason">{item.rationale}</p>
      <dl>
        <dt>Time · UTC</dt><dd>{item.utc && date(item.utc) + ' · '}{clock(item.utc, item.precision)}</dd>
        <dt>Precision</dt><dd>{item.precision}</dd>
        <dt>Rule</dt><dd>{item.rule_version}</dd>
      </dl>
      {item.technique && <>
        <h4>Analyst attribution</h4>
        <dl>
          <dt>ATT&amp;CK technique</dt><dd>{item.technique}</dd>
          {item.technique_rule && <><dt>Mapping rule</dt><dd>{item.technique_rule}</dd></>}
        </dl>
        {item.technique_rationale && <p className="reason">{item.technique_rationale}</p>}
      </>}
    </div>
    {citations(item.event_ids,'Supporting records')}
    {item.conflicts.length > 0 && citations(item.conflicts,'Conflicting records')}
    <div className="record-id"><CopyId value={item.finding_id}/></div>
  </>
}

export function CopyId({value}: {value:string}) {
  const [copied,setCopied] = useState(false)
  useEffect(() => {
    if (!copied) return
    const timeout = window.setTimeout(() => setCopied(false),1800)
    return () => window.clearTimeout(timeout)
  },[copied])
  return <button type="button" className="mono copy" title={'Copy ' + value} onClick={async () => {
    try { await navigator.clipboard.writeText(value); setCopied(true) }
    catch { window.prompt('Copy this identifier', value) }
  }}>
    <span>{copied ? 'Copied' : value}</span>
    {copied ? <Check size={13}/> : <Copy size={13}/>}
  </button>
}

function ObservationDetails({id, data: investigation, select}: {id:string, data: CaseData, select: (s:Selection)=>void}) {
  const {data, error} = useJSON<Observation>('/api/events/' + encodeURIComponent(id))
  if (!data) return <p className="inset muted">{error || 'Loading record…'}</p>
  const related = investigation.findings.filter(f => f.event_ids.includes(id) || f.conflicts.includes(id))
  const source = investigation.evidence.find(e => e.evidence_id === data.evidence_id)
  return <>
    <div className="inset">
      <div className="inline"><span className={'dot ' + data.source}/>{label(data.source)} · {data.host}</div>
      <h3>{label(data.kind)}</h3>
      <div className="mono object wrap">{data.object}</div>
      <h4>Time record</h4>
      <dl>
        <dt>Original</dt><dd>{data.raw_time ?? 'Undated'}</dd>
        <dt>Normalized</dt><dd>{data.utc || 'Undated'}</dd>
        <dt>Correction</dt><dd>{offsetLabel(data.clock_offset_ms)}</dd>
        <dt>Precision</dt><dd>{data.precision}</dd>
        <dt>Meaning</dt><dd>{data.time_meaning}</dd>
      </dl>
      <h4>Evidence location</h4>
      <dl>
        <dt>Evidence ID</dt><dd>{data.evidence_id}</dd>
        <dt>Source file</dt><dd>{source?.path || 'Unknown'}</dd>
        <dt>Locator</dt><dd>{data.locator}</dd>
      </dl>
      {Object.keys(data.details).length > 0 && <>
        <h4>Original fields</h4>
        <pre>{JSON.stringify(data.details,null,2)}</pre>
      </>}
    </div>
    {related.length > 0 && <section className="references">
      <h4>Related findings</h4>
      {related.map(f => <button key={f.finding_id} className="citation" onClick={() => select({finding:f})}>
        <Link2 size={15}/><strong>{label(f.action)}</strong><Status value={f.assessment}/><ChevronRight size={15}/>
      </button>)}
    </section>}
    <div className="record-id"><CopyId value={data.event_id}/></div>
  </>
}

export function Inspector({selection, data, select, close}: {
  selection: Selection | null, data: CaseData, select: (s: Selection) => void, close: () => void
}) {
  const panel = useRef<HTMLElement>(null)
  const isCitation = selection?.finding && selection.event
  useEffect(() => {
    if (panel.current) panel.current.scrollTop = 0
  }, [selection])
  return <aside ref={panel} className="panel inspector">
    <div className="panel-head">
      {isCitation ? <button className="text-btn" onClick={() => select({finding:selection.finding!})}>
        <ArrowLeft size={16}/> Back to finding
      </button> : <h2><Focus size={17}/>{selection?.event ? 'Record details' : 'Finding details'}</h2>}
      <button className="icon close" onClick={close} aria-label="Close inspector"><X size={18}/></button>
    </div>
    {!selection ? <div className="empty"><FileSearch/><h3>Inspect evidence</h3>Choose a record or finding to see its details.</div>
    : selection.event ? <ObservationDetails id={selection.event} data={data} select={select}/>
    : <FindingDetails item={selection.finding!} select={select}/>}
  </aside>
}
