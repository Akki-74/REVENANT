import {ArrowRight, ChartColumn, Download, FileCheck, GitCompareArrows, Layers} from 'lucide-react'
import {caseLink, caseURL, clock, date, elapsedMs, label, pairedBaseline, percentage, provenanceLink, referenceTimestamp, scoreChange, secondDifference, timingCaption, useJSON} from './model'
import type {Benchmark, BenchmarkCase, CaseData, Catalog, Metrics} from './model'
import './benchmark.css'

function Rates({metrics:m}:{metrics:Metrics}) {
  return <div className="stats">
    {m.same_second===null && <div><span>Interval matches</span><b>{m.matched} / {m.total}</b><small>Within labeled windows</small></div>}
    <div><span>Precision</span><b>{percentage(m.precision)}</b><small>{m.matched} / {m.predicted} predictions</small></div>
    <div><span>Recall</span><b>{percentage(m.recall)}</b><small>{m.matched} / {m.total} labels</small></div>
    <div><span>F1 score</span><b>{percentage(m.f1)}</b><small>2 × matches / (predictions + labels)</small></div>
    {m.same_second!==null && <div><span>Same-second recovery</span><b>{percentage(m.recovery)}</b><small>{m.same_second} / {m.total} labels</small></div>}
  </div>
}

function ScoreHeaders({report}:{report:Benchmark}) {
  const interval = report.timing === 'interval'
  return <><th>{interval?'Interval matches':'Matches'} / labels</th><th>False positives</th><th>Missed</th><th>Unresolved</th>
    <th>Precision</th><th>Recall</th><th>F1</th>{!interval && <th>Same second</th>}</>
}

function Scores({metrics:m}:{metrics:Metrics}) {
  return <><td>{m.matched} / {m.total}</td><td>{m.false_positives}</td><td>{m.missed}</td><td>{m.unresolved}</td>
    <td>{percentage(m.precision)}</td><td>{percentage(m.recall)}</td><td>{percentage(m.f1)}</td>
    {m.same_second!==null && <td>{m.same_second} / {m.total} · {percentage(m.recovery)}</td>}</>
}

const launchMeasures = [
  ['matched','Matches',false], ['false_positives','False positives',false],
  ['missed','Missed',false], ['unresolved','Unresolved',false],
  ['precision','Precision',true], ['recall','Recall',true], ['f1','F1',true],
] as const

function RuleScores({scope,before,after,rules}:{scope:string,before:Metrics,after:Metrics,rules:readonly [string,string]}) {
  return <table>
    <caption>{scope} <span className="muted">· {after.total} {after.total===1?'label':'labels'}</span></caption>
    <thead><tr>
      <th scope="col">Measure</th><th scope="col" className="mono">{rules[0]}</th>
      <th scope="col" className="mono">{rules[1]}</th><th scope="col">Change</th>
    </tr></thead>
    <tbody>{launchMeasures.map(([key,name,rate])=>{
      const change = scoreChange(before[key],after[key],rate)
      return <tr key={key}>
        <th scope="row">{name}</th>
        <td>{rate ? percentage(before[key]) : before[key]}</td>
        <td>{rate ? percentage(after[key]) : after[key]}</td>
        <td className={/^[+-]/.test(change)?'changed':'muted'}>{change}</td>
      </tr>
    })}</tbody>
  </table>
}

function LaunchComparison({report,session}:{report:Benchmark,session:BenchmarkCase}) {
  const baseline = pairedBaseline(report,session)
  if (!baseline) return null
  const rules = [report.baseline?.rule ?? (report.retrospective?'intent-1':'launch-1'),
                 report.rule ?? (report.retrospective?'episode-1':'intent-1')] as const
  const changes = report.retrospective && report.action_changes?.find(row=>row.session_id===session.session_id)
  return <section className="inset launch-comparison" aria-labelledby="launch-comparison-title">
    <h2 id="launch-comparison-title"><GitCompareArrows size={17}/>Launch rule comparison</h2>
    {report.retrospective ?
      <p><code>episode-1</code> groups repeat starts of the same program on the same host with the same recorded parent within three seconds of the first start. This can merge separate launches. Both rules use the same previously examined sessions and labels. Performance on new sessions remains unknown.</p> :
      <p>Both rules use the same evidence and labels. The new rule, <code>intent-1</code>, leaves a launch unresolved when only Prefetch records execution or when several shell starts for the same program share a second on one host. A process start alone cannot establish user intent.</p>}
    <div className="launch-tables">
      <RuleScores rules={rules} scope={'Current session · '+session.session_id} before={baseline.session} after={session.metrics}/>
      <RuleScores rules={rules} scope="All sessions" before={baseline.overall} after={report.overall}/>
    </div>
    <small>Change compares {rules[1]} with {rules[0]}. Rate changes use percentage points (pp). Unresolved findings stay outside the prediction count.</small>
    {changes && <details>
      <summary>{session.session_id} matches · {changes.retained.length} retained · {changes.lost.length} lost · {changes.gained.length} gained</summary>
      <div className="comparison">
        <span>Matched by both · {changes.retained.join(', ') || 'None'}</span>
        <span>Only {rules[0]} · {changes.lost.join(', ') || 'None'}</span>
        <span>Only {rules[1]} · {changes.gained.join(', ') || 'None'}</span>
      </div>
    </details>}
  </section>
}

function FindingLink({id}:{id:string}) {
  return <a className="text-btn mono" href={'#workspace?view=Findings&id='+encodeURIComponent(id)}>{id}<ArrowRight size={13}/></a>
}

export function Review({result,findings}:{result:NonNullable<CaseData['evaluation']>, findings:CaseData['findings']}) {
  const interval = result.timing === 'interval'
  const observed = new Map(findings.map(f=>[f.finding_id,f]))
  const boundaries = result.matches.filter(m=>m.reference_utc && m.delta_seconds!==null && m.delta_seconds!==0)
  return <div className="score-review">
    {!interval && boundaries.length>0 && <details>
      <summary>Crossed a UTC second boundary · {boundaries.length}</summary>
      <p className="muted">The signed offset subtracts the client timestamp from the finding time. Scoring compares the UTC seconds containing those times.</p>
      {boundaries.map(m=>{
        const finding = observed.get(m.finding_id)
        return <div className="score-offset" key={m.action_id}>
          <div>{m.action_id} · {finding && label(finding.action)}<br/><FindingLink id={m.finding_id}/></div>
          <div className="mono"><div>{finding?.utc}</div><div className="muted">{m.reference_utc}</div></div>
          <div className="mono">{elapsedMs(finding?.utc,m.reference_utc)}<small>{secondDifference(m.delta_seconds)} scored</small></div>
        </div>
      })}
    </details>}
    {result.matches.length > 0 && <details>
      <summary>Inspect {result.matches.length} matched {result.matches.length===1?'action':'actions'}</summary>
      <div className="table-wrap"><table>
        <thead><tr><th>Reference action</th><th>Finding</th><th>Finding · UTC</th>{interval ?
          <><th>Start · UTC</th><th>End · UTC</th></> :
          <><th>Reference · UTC</th><th>Finding − reference · whole seconds</th></>}</tr></thead>
        <tbody>{result.matches.map(m=>{
          const finding = observed.get(m.finding_id)
          return <tr key={m.action_id}>
            <td className="mono">{m.action_id}</td>
            <td>{finding && <div>{label(finding.action)} · {finding.object}</div>}<FindingLink id={m.finding_id}/></td>
            <td>{finding?.utc}</td>
            {interval ? <><td>{m.start_utc}</td><td>{m.end_utc}</td></> :
              <><td>{referenceTimestamp(m.reference_utc)}</td><td>{secondDifference(m.delta_seconds)}</td></>}
          </tr>
        })}</tbody>
      </table></div>
    </details>}
    {(['missed','false_positives','unresolved'] as const).map(key=>result[key].length>0 && <details key={key}>
      <summary>{label(key)} · {result[key].length}</summary>
      <div className="score-ids">{result[key].map(id=>key==='missed'?<code key={id}>{id}</code>:<FindingLink key={id} id={id}/>)}</div>
    </details>)}
    <details>
      <summary>Evaluation provenance</summary>
      <dl>
        <dt>Scored</dt><dd>{date(result.evaluated_at)} · {clock(result.evaluated_at)} UTC</dd>
        <dt>Label SHA-256</dt><dd>{result.truth_sha256}</dd>
        <dt>ATT&amp;CK coverage</dt><dd>{percentage(result.technique_coverage)}</dd>
        {result.unsupported_techniques.length>0 && <><dt>Unsupported techniques</dt><dd>{result.unsupported_techniques.join(', ')}</dd></>}
      </dl>
    </details>
  </div>
}

function Collection({report,session}:{report:Benchmark,session:BenchmarkCase}) {
  const {data} = useJSON<Catalog>('/api/cases')
  const slugs = new Map(data?.cases.map(c=>[c.case_id,c.slug]))
  return <section className="panel evaluation benchmark">
    <div className="panel-head"><h2><ChartColumn size={18}/>All sessions <span className="count">{report.case_count}</span></h2>
      <a className="text-btn" href={caseURL('/api/benchmark')} download="benchmark.json"><Download size={14}/>Export results</a>
    </div>
    <Rates metrics={report.overall}/>
    <p className="summary-line muted">Rates use pooled counts from this benchmark only. {report.study_note}</p>
    {report.by_action && <div className="score-rates">
      {Object.entries(report.by_action).map(([name,row])=><div key={name}>
        <div className="score-caption"><strong>{label(name)}</strong><span>{percentage(row.total ? row.same_second/row.total : null)}</span></div>
        <progress aria-label={label(name)+' same-second recovery'} value={row.same_second} max={row.total || 1}/>
        <small>{row.same_second} of {row.total} labels in the same UTC second · {row.matched} matched</small>
      </div>)}
    </div>}
    {report.controls && <div className="score-controls">
      <div><h2>Negative controls</h2>
        <small>All sessions · {report.controls.total} requests where no file save was expected</small></div>
      <div><strong className={report.controls.false_saves?'errors':'ok'}>{report.controls.false_saves}</strong><small>False saves</small></div>
      <div><strong>{report.controls.unresolved}</strong><small>Unresolved</small></div>
    </div>}
    <div className="inset">
      <div className="table-wrap"><table>
        <thead><tr><th>Session</th><ScoreHeaders report={report}/></tr></thead>
        <tbody>{report.cases.map(c=>{
          const slug = slugs.get(c.case_id)
          const current = c.case_id === session.case_id
          return <tr key={c.case_id}>
            <th scope="row">{current || !slug ? c.session_id :
              <a className="text-btn" href={caseLink(slug,true,'Evaluation')}>{c.session_id}<ArrowRight size={13}/></a>}
              {current && <small>Current session</small>}</th>
            <Scores metrics={c.metrics}/>
          </tr>
        })}</tbody>
        <tfoot><tr><th scope="row">All sessions</th><Scores metrics={report.overall}/></tr></tfoot>
      </table></div>
      {report.ablations.length>0 && <details>
        <summary>Compare source omissions across sessions</summary>
        <p className="muted">Each pair includes only sessions with that source. Both rows use the same labels.</p>
        <div className="table-wrap"><table>
          <thead><tr><th>Source</th><th>Sessions</th><th>Run</th><ScoreHeaders report={report}/></tr></thead>
          {report.ablations.map(row=><tbody key={row.omitted}>
            <tr><th scope="rowgroup" rowSpan={2}>{label(row.omitted)}</th><td rowSpan={2}>{row.case_count}</td>
              <td>Full</td><Scores metrics={row.baseline}/></tr>
            <tr><td>Omitted</td><Scores metrics={row.metrics}/></tr>
          </tbody>)}
        </table></div>
      </details>}
    </div>
  </section>
}

export function BenchmarkView({report,session,data}:{
  report:Benchmark, session:BenchmarkCase, data:CaseData
}) {
  const {evaluation} = data
  const source = provenanceLink(session.label_source)
  return <>
    <section className="panel evaluation benchmark">
      <div className="panel-head"><h2><FileCheck size={18}/>{report.retrospective?'Retrospective evaluation':'Session evaluation'}</h2>
        <span className="mono muted">{session.session_id} · {session.sources.map(label).join(' + ')}</span>
      </div>
      <Rates metrics={session.metrics}/>
      <LaunchComparison report={report} session={session}/>
      <div className="inset score-method">
        {session.scope && <p>{session.scope}</p>}
        <p>Label source · {source ? <a className="text-btn" href={source} target="_blank" rel="noreferrer">View original labels at {new URL(source).hostname}</a> : session.label_source}</p>
        <p className="muted">{timingCaption(report)} Unresolved findings are excluded from predictions. N/A means the denominator is zero.</p>
        {!!data.limitations?.length && <details>
          <summary>Session limitations</summary>
          <ul>{data.limitations.map((text,index)=><li key={index}>{text}</li>)}</ul>
        </details>}
      </div>
      <div className="inset">
        <h2><Layers size={17}/>Source comparison</h2>
        <div className="table-wrap"><table>
          <thead><tr><th>Run</th><ScoreHeaders report={report}/></tr></thead>
          <tbody>
            <tr><th scope="row">All sources</th><Scores metrics={session.metrics}/></tr>
            {session.ablations.map(row=><tr key={row.omitted}>
              <th scope="row">Without {label(row.omitted)}</th><Scores metrics={row.metrics}/>
            </tr>)}
          </tbody>
        </table></div>
        {evaluation?.comparisons.map(c=><details key={c.omitted}>
          <summary>Without {c.omitted} · {c.lost_actions.length} lost · {c.gained_actions.length} gained</summary>
          <div className="comparison">
            {c.lost_actions.length>0 && <span>Lost actions · {c.lost_actions.join(', ')}</span>}
            {c.gained_actions.length>0 && <span>Gained actions · {c.gained_actions.join(', ')}</span>}
            {c.unresolved_claims.length>0 && <span>Unresolved · {c.unresolved_claims.join(', ')}</span>}
            {!c.lost_actions.length && !c.gained_actions.length && !c.unresolved_claims.length && <span>Same recovered actions, no unresolved claims</span>}
          </div>
        </details>)}
      </div>
      {evaluation && <Review result={evaluation} findings={data.findings}/>}
    </section>
    <Collection report={report} session={session}/>
  </>
}
