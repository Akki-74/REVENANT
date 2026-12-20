import {useState, type ReactNode} from 'react'
import {Activity, ArrowDown, CalendarClock, ChevronDown, ChevronLeft, ChevronRight, Clock3, Database, HardDrive, Laptop, MemoryStick, Network, Search, X} from 'lucide-react'
import type {CaseData, Filters, Observation, Page, Selection} from './model'
import {clock, date, initialFilters, label, unique} from './model'

const icons: Record<string, typeof Laptop> = {windows:Laptop,disk:HardDrive,memory:MemoryStick,network:Network}
const order = Object.keys(icons)
export const PAGE_SIZE = 25

function lanes(events: Observation[]) {
  const sources = unique(events.map(e => e.source)).sort((a,b) => order.indexOf(a) - order.indexOf(b))
  const dated = events.filter(e => e.utc)
  const stamps = dated.map(e => Date.parse(e.utc!))
  const first = Math.min(...stamps)
  const last = Math.max(...stamps)
  return {
    first, last, dated,
    rows: sources.map(source => {
      const records = dated.filter(e => e.source === source)
      const groups: {pos:number, items:Observation[]}[] = []
      for (const item of records) {
        const pos = first === last ? 50 : 100 * (Date.parse(item.utc!) - first) / (last - first)
        const previous = groups.at(-1)
        // Fold nearby points into one accessible cluster. The table still contains every row.
        if (previous && pos - previous.pos < 5) previous.items.push(item)
        else groups.push({pos,items:[item]})
      }
      return {source,groups,total:records.length}
    })
  }
}

type Inspect = {selection: Selection | null, select: (s:Selection) => void}
function Plot({events, selection, select}: {events:Observation[]} & Inspect) {
  const {first, last, dated, rows} = lanes(events)
  const [cluster, setCluster] = useState<Observation[] | null>(null)
  if (!dated.length) return <section className="panel chart empty">
    <Activity size={18}/>No dated observations on this page
  </section>
  const selected = selection?.event ? [selection.event] : selection?.finding?.event_ids || []
  const multipleDays = last - first > 86400000
  const marks = first === last ? [2] : [0,1,2,3,4]
  return <section className="panel chart">
    <div className="panel-head">
      <h2><Activity size={17}/>Source activity</h2>
      <span className="muted">{dated.length} dated on this page · UTC</span>
    </div>
    <div className="graph">
      {rows.map(({source,groups,total}) => {
        const Icon = icons[source] ?? Database
        return <div className={'lane ' + source} key={source}>
          <span className="inline source-label"><Icon size={15}/>{label(source)}</span>
          <div className="track">
            {marks.map(i => <span aria-hidden key={i} className={'tick tick-' + i} style={{left:i * 25 + '%'}}/>)}
            {groups.map(({pos, items}) => {
              const active = items.some(e => selected.includes(e.event_id))
              const title = items.map(e => clock(e.utc,e.precision) + ' · ' + label(e.kind) + ' · ' + e.host).join('\n')
              return <button key={items[0].event_id} className={'node' + (active ? ' active' : '')} style={{left:pos+'%'}}
                title={title} aria-label={title} aria-pressed={active}
                onClick={() => {
                  setCluster(items.length > 1 ? items : null)
                  if (items.length === 1) select({event:items[0].event_id})
                }}>
                <span>{items.length > 1 ? items.length : ''}</span>
              </button>
            })}
          </div>
          <span className="mono muted source-count">{total}</span>
        </div>
      })}
      <div className="axis mono muted">
        {marks.map(i => {
          const utc = new Date(first + (last-first) * i/4).toISOString()
          return <span className={'tick-' + i} key={i} style={{left:i*25+'%'}}>{multipleDays ? utc.slice(5,10) : clock(utc)}</span>
        })}
      </div>
    </div>
    {cluster && <div className="cluster">
      <button className="icon" aria-label="Dismiss cluster" onClick={() => setCluster(null)}><X size={15}/></button>
      {cluster.map(item => <button key={item.event_id} onClick={() => select({event:item.event_id})}>
        {clock(item.utc,item.precision)} · {label(item.kind)} · {item.locator}
      </button>)}
    </div>}
  </section>
}

function Select({title, value, onChange, items}: {title:string, value:string, onChange:(value:string)=>void, items:string[]}) {
  return <div className={'select' + (value ? ' selected' : '')}>
    <select aria-label={title} value={value} onChange={e => onChange(e.target.value)}>
      <option value="">All {title.toLowerCase()}s</option>
      {items.map(x => <option key={x} value={x}>{label(x)}</option>)}
    </select>
    <ChevronDown size={14}/>
  </div>
}

function FiltersBar({data, filters, change}: {data:CaseData,filters:Filters,change:(filters:Filters)=>void}) {
  const [showTime,setShowTime] = useState(!!(filters.start || filters.end))
  const set = (key:keyof Filters) => (value:string) => change({...filters,[key]:value})
  return <div className="tools">
    <div className="search">
      <Search size={16}/>
      <input type="search" autoComplete="off" placeholder="Search records" aria-label="Search records" value={filters.q} onChange={e => set('q')(e.target.value)}/>
    </div>
    <Select title={data.kind==='lab'?'Endpoint':'Host'} value={filters.host} items={unique(data.evidence.map(x=>x.host))} onChange={set('host')}/>
    <Select title="Source" value={filters.source} items={unique(data.evidence.map(x=>x.source))} onChange={set('source')}/>
    <Select title="Assessment" value={filters.assessment} items={['corroborated','single-source','unresolved']} onChange={set('assessment')}/>
    <button aria-expanded={showTime} className={'control' + (filters.start || filters.end ? ' selected':'')} onClick={() => setShowTime(!showTime)}>
      <CalendarClock size={15}/>Time
    </button>
    {Object.values(filters).some(Boolean) && <button className="text-btn" onClick={() => change(initialFilters)}>Reset</button>}
    {showTime && <div className="time-filter">
      {(['start','end'] as const).map(key => <label key={key}>{label(key)} · UTC
        <input type="datetime-local" step="1" value={filters[key]} onChange={e=>set(key)(e.target.value)}/>
      </label>)}
      {(filters.start || filters.end) && <button className="text-btn" onClick={()=>change({...filters,start:'',end:''})}>Clear time</button>}
    </div>}
  </div>
}

function Empty({children}: {children:ReactNode}) {
  return <div className="empty" role="status"><Clock3/>{children}</div>
}

export function Pagination({offset,count,total,move}:{
  offset:number, count:number, total:number, move:(offset:number)=>void
}) {
  return <div className="paging">
    <span role="status">{offset+1}–{offset+count} of {total}</span>
    <button className="icon" aria-label="Previous page" disabled={!offset} onClick={()=>move(offset-PAGE_SIZE)}><ChevronLeft size={16}/></button>
    <button className="icon" aria-label="Next page" disabled={offset+count >= total} onClick={()=>move(offset+PAGE_SIZE)}><ChevronRight size={16}/></button>
  </div>
}

type TimelineProps = Inspect & {
  data:CaseData, page?:Page, error?:string, filters:Filters, change:(filters:Filters)=>void,
  offset:number, move:(offset:number)=>void
}

export function Timeline({data, page, error, filters, change, offset, move, selection, select}:TimelineProps) {
  const records = page?.items || []
  const start = records[0]?.utc?.slice(0,10)
  const multi = records.some(e=>e.utc && e.utc.slice(0,10) !== start)
  const omitted = data.omitted.includes(filters.source)
  return <div className="left">
    {page ? <Plot key={records.map(r=>r.event_id).join(',')} events={records} selection={selection} select={select}/> :
      <section className="panel chart empty"><Activity size={18}/>{error ? 'Activity unavailable' : 'Loading source activity…'}</section>}
    <section className="panel records">
      <div className="panel-head">
        <h2>Observations<span className="count">{page ? page.total : '…'}</span></h2>
        {start && !multi && <span className="muted">{date(records[0].utc)}</span>}
      </div>
      <FiltersBar data={data} filters={filters} change={change}/>
      {error ? <Empty>{error}</Empty> : !page ? <Empty>Loading observations…</Empty> :
        !records.length ? <Empty>{omitted ? 'This source was omitted from the run.' :
          data.event_count ? 'No observations match these filters.' : 'This run has no observations.'}
          {Object.values(filters).some(Boolean) && <button className="text-btn" onClick={()=>change(initialFilters)}>Clear filters</button>}</Empty> :
        <>
          <div className="row columns"><span className="inline">Time · UTC <ArrowDown size={12}/></span><span>{data.kind==='lab'?'Endpoint':'Host'}</span><span>Source</span><span>Activity</span><span>Object</span></div>
          {records.map((event,index) => {
            const active = selection?.event === event.event_id
            const linked = !selection?.event && selection?.finding?.event_ids.includes(event.event_id)
            return <div key={event.event_id}>
              {!event.utc && (index === 0 || records[index-1].utc) && <div className="undated">Undated observations</div>}
              <button className={'row record' + (active ? ' active' : '') + (linked ? ' linked' : '')}
                aria-pressed={active} onClick={()=>select({event:event.event_id})}>
                <span className="mono time" title={event.utc ?? undefined}>
                  {multi && event.utc && <small>{date(event.utc)}</small>}{clock(event.utc,event.precision)}
                </span>
                <span className="mono host">{event.host}</span>
                <span className="inline source"><span className={'dot ' + event.source}/>{label(event.source)}</span>
                <span className="kind">{label(event.kind)}</span>
                <span className="mono muted file" title={event.object}>{event.object || '—'}</span>
              </button>
            </div>
          })}
          <Pagination offset={offset} count={records.length} total={page.total} move={move}/>
        </>}
    </section>
  </div>
}
