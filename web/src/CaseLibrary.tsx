import {useRef, useState} from 'react'
import {ArrowUpRight, Check, ChevronDown, ExternalLink, FolderOpen, Library, Search, X} from 'lucide-react'
import {caseLabel, caseLink, label, provenanceLink, useJSON} from './model'
import type {CaseData, Catalog} from './model'
import './library.css'

export function CaseSwitcher({workspace = false}: {workspace?: boolean}) {
  const {data} = useJSON<Catalog>('/api/cases')
  const dialog = useRef<HTMLDialogElement>(null)
  const [search, setSearch] = useState('')
  if (!data?.cases?.length || data.cases.length === 1) return null
  const active = new URLSearchParams(location.search).get('case') || data.active
  const cases = data.cases.filter(c =>
    [c.case_id,c.title,c.kind,...c.sources].join(' ').toLowerCase().includes(search.trim().toLowerCase()))
  return <>
    <button className="switch-case" type="button" aria-haspopup="dialog" aria-label="Switch case" title="Switch case"
      onClick={()=>dialog.current?.showModal()}>
      <FolderOpen size={16}/><span>Switch case</span><ChevronDown size={13}/>
    </button>
    <dialog className="library" aria-labelledby="library-title" ref={dialog}
      onKeyDown={event=>event.stopPropagation()} onClose={()=>setSearch('')}>
      <div className="library-head">
        <h2 id="library-title"><Library size={18}/>Case library<span className="count">{data.cases.length}</span></h2>
        <button className="icon" type="button" aria-label="Close case library" onClick={()=>dialog.current?.close()}><X size={18}/></button>
      </div>
      {data.cases.length > 5 && <div className="search">
        <Search size={16}/><input type="search" aria-label="Search cases" placeholder="Search cases or sources"
          value={search} onChange={e=>setSearch(e.target.value)}/>
      </div>}
      <div className="library-list">
        {cases.map(c => {
          const selected = c.slug === active
          return <a key={c.slug} href={caseLink(c.slug,workspace)} aria-current={selected ? 'page' : undefined}
            onClick={event=>{if (selected) {event.preventDefault(); dialog.current?.close()}}}>
            <span className="library-id mono">{c.case_id} · {label(c.kind)}</span>
            <strong>{c.title}</strong>
            <span className="library-meta">
              {c.event_count.toLocaleString()} {c.event_count === 1 ? 'observation':'observations'}
              {' · '}{c.finding_count} {c.finding_count === 1 ? 'finding':'findings'}
              {c.sources.length > 0 && ' · ' + c.sources.map(label).join(', ')}
            </span>
            {selected ? <Check size={18} aria-label="Current case"/> : <ArrowUpRight size={17}/>}
          </a>
        })}
        {!cases.length && <p className="empty" role="status">No cases match your search.</p>}
      </div>
    </dialog>
  </>
}

export function CaseOrigin({data}: {data: CaseData}) {
  const {provenance, limitations} = data
  if (!provenance?.length && !limitations?.length) return null
  return <section className="panel origin">
    <div className="panel-head"><h2><Library size={17}/>Provenance</h2><span className="muted">{caseLabel(data)}</span></div>
    {provenance?.map((entry,index) => {
      const url = provenanceLink(entry.url)
      return <article key={index}>
        {url ? <a href={url} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer">
          {entry.title || url}<ExternalLink size={14} aria-label="Opens in a new tab"/>
        </a> : <strong>{entry.title || 'Source record'}</strong>}
        {entry.description && <p>{entry.description}</p>}
        {entry.sha256 && <div className="mono">SHA-256 · {entry.sha256}</div>}
      </article>
    })}
    {!!limitations?.length && <div className="limits"><h2>Limitations</h2>
      <ul>{limitations.map((text,index)=><li key={index}>{text}</li>)}</ul>
    </div>}
  </section>
}
