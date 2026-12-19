import {useEffect,useRef,useState} from 'react'
import {ArrowRight, ArrowUpRight, ChevronLeft, ChevronRight, CirclePause, CirclePlay, Layers, Mouse, Pause, Play, RotateCcw, ScanLine, SkipBack, SkipForward} from 'lucide-react'
import '@fontsource/barlow-condensed/latin-600.css'
import {availableLayers,benchmarkCase,captureLocation,caseLabel,clock,date,label,replayWindow,unique} from './model'
import {CaseSwitcher} from './CaseLibrary'
import type {CaseData} from './model'
import {mountRig,sources} from './hardware'
import type {RigState} from './hardware'
import './experience.css'

const names=['Windows','Memory','Network','Disk']
const explanation=[
  'Windows records show what the workstation reported, including process starts, document activity and save requests.',
  'A memory snapshot can confirm which process was present when the image was captured. It cannot establish an exact start time on its own.',
  'Network records show when hosts communicated. A connection alone cannot establish whether a file was saved.',
  'Disk records can establish a completed write. The original timestamp and any clock correction remain visible in the workspace.'
]
const descriptions=[
  'Inspect Windows records in time order. Check the recorded host, event type and source fields before drawing conclusions.',
  'Inspect the process and memory records captured in this snapshot. Collection time and process activity can describe different moments.',
  'Inspect communication between endpoints. A connection alone cannot establish whether a file was saved.',
  'Inspect filesystem observations and compare source timestamps with their normalized values in the workspace.'
]
const pad=(n:number)=>String(n).padStart(2,'0')
const endpoint=(view:string,params:Record<string,string>={})=>'#workspace?'+new URLSearchParams({view,...params})
const duration=7000

function Hardware({rig,choose,available}:{rig:RigState,choose:(i:number)=>void,available:number[]}){
  const canvas=useRef<HTMLCanvasElement>(null)
  const info=useRef(rig)
  const handle=useRef(choose)
  const buttons=useRef<(HTMLButtonElement|null)[]>([])
  const [failed,setFailed]=useState(false)
  info.current=rig
  handle.current=choose
  useEffect(()=>{
    const el=canvas.current!
    try {
      return mountRig(el,()=>info.current,i=>handle.current(i),points=>{
        const w=el.clientWidth
        points.forEach(({x,y},i)=>{
          const button=buttons.current[i]
          if(!button)return
          const left=w-button.offsetWidth-8
          button.style.transform='translate3d('+left+'px,'+(y-button.offsetHeight/2)+'px,0)'
          button.style.setProperty('--stem',Math.max(11,left-x-4)+'px')
        })
      })
    }catch(error){
      console.error(error)
      setFailed(true)
    }
  },[])
  return <div className={'rv-art'+(failed?' rv-flat':'')}>
    <canvas ref={canvas} aria-label="Drag to orbit the model or choose an available evidence layer by name."/>
    {names.map((name,i)=><button className="rv-pin" key={name} aria-pressed={rig.focus.includes(i)}
      disabled={!available.includes(i)} title={available.includes(i)?name:name+' unavailable in this run'}
      ref={el=>{buttons.current[i]=el}} onClick={()=>choose(i)}><span>{pad(i+1)}</span>{name}</button>)}
  </div>
}

export default function Experience({data}:{data:CaseData}){
  const available=availableLayers(data.evidence,sources)
  const [mode,setMode]=useState(0)
  const [layer,setLayer]=useState(available[0]??0)
  const [index,setIndex]=useState(0)
  const [playing,setPlaying]=useState(false)
  const [motion,setMotion]=useState(()=>!matchMedia('(prefers-reduced-motion: reduce)').matches)
  const [reset,setReset]=useState(0)
  const total=data.findings.length, finding=data.findings[index]
  const strip=replayWindow(total,index)
  const hosts=unique(data.evidence.filter(e=>e.status==='verified').map(e=>e.host))
  const items=data.evidence.filter(e=>e.source===sources[layer]&&e.status==='verified')
  const count=items.reduce((sum,e)=>sum+e.accepted,0)
  const cited=unique((finding?.event_ids||[]).map(id=>data.citation_sources?.[id]).filter(Boolean))
  const focus=mode===1?[layer]:mode===2?cited.map(s=>sources.indexOf(s)):available.length===sources.length?[]:available
  const selected=useRef<HTMLButtonElement>(null)
  const demo=data.case_id==='RV-001'&&(!data.kind||data.kind==='synthetic')
  const session=benchmarkCase(data)
  const activeNames=available.map(i=>names[i]).join(', ')
  const layerNumber=available.indexOf(layer)
  const modes=['Overview','Evidence layers',total?'Case replay':'Manifest']
  function pick(i:number){
    if(!available.includes(i))return
    setLayer(i)
    setPlaying(false)
    setMode(1)
  }
  function cycle(delta:number){
    if(available.length)pick(available[(layerNumber+available.length+delta)%available.length])
  }
  function seek(i:number, play=false){
    if(!total)return
    setMode(2)
    setPlaying(play)
    setIndex((i+total)%total)
  }
  function toggle(){
    if(playing)setPlaying(false)
    else seek(mode!==2 || index===total-1?0:index,true)
  }
  function navigate(i:number){
    if(i===1)pick(layer)
    else if(i===2)seek(index)
    else {setMode(0);setPlaying(false);setReset(v=>v+1)}
  }
  useEffect(()=>{
    document.title='REVENANT · '+data.title
  },[data.title])
  useEffect(()=>{
    if(mode===2){
      const strip=selected.current?.parentElement
      if(strip&&selected.current)strip.scrollLeft=selected.current.offsetLeft-strip.clientWidth/2+selected.current.offsetWidth/2
    }
    if(!playing)return
    const timer=setTimeout(()=>{
      if(index===total-1)setPlaying(false)
      else setIndex(n=>n+1)
    },duration)
    return ()=>clearTimeout(timer)
  },[index,mode,playing,total])
  useEffect(()=>{
    function keydown(e:KeyboardEvent){
      if(e.altKey||e.ctrlKey||e.metaKey||e.target instanceof HTMLInputElement)return
      if(e.key==='Escape')navigate(0)
      if(e.key==='ArrowRight'||e.key==='ArrowLeft'){
        e.preventDefault()
        const delta=e.key==='ArrowRight'?1:-1
        if(mode===1)cycle(delta)
        else if(!total)pick(layer)
        else seek(mode===0?delta===1?0:total-1:index+delta)
      }
    }
    window.addEventListener('keydown',keydown)
    return ()=>window.removeEventListener('keydown',keydown)
  })
  return <div className={'rv-site'+(motion?'':' rv-static')}>
    <div className="rv-grid"/>
    <div className="rv-shell">
      <div className="rv-header">
        <div className="rv-library">
          <button className="rv-logo" onClick={()=>navigate(0)}><img width="35" height="35" src="/mark.svg" alt=""/>REVENANT</button>
          <CaseSwitcher/>
        </div>
        <div className="rv-nav" role="navigation" aria-label="Case explorer">
          {modes.map((name,i)=>i===2&&!total?<a key={name} href={endpoint('Evidence')}>{name}</a>:
            <button key={name} disabled={i===1&&!available.length} aria-current={mode===i?'page':undefined} onClick={()=>navigate(i)}>{name}</button>)}
        </div>
        <a className="rv-open" href="#workspace">Open workspace <ArrowUpRight size={16}/></a>
      </div>
      <div className="rv-stage">
        <Hardware rig={{focus,motion,reset}} choose={pick} available={available}/>
        <div className="rv-copy" key={mode+'-'+layer+'-'+index} aria-live="polite">
          {mode===0?<div>
            <div className="rv-eyebrow"><i/> Digital forensics <span>/</span> {caseLabel(data)}</div>
            <h1>REVENANT</h1>
            <p className="rv-tagline">{demo?'Reconstruct the incident.':data.title}</p>
            <p>{total?'Trace':'Explore'} {data.event_count.toLocaleString()} {data.event_count===1?'observation':'observations'} {available.length?'from '+activeNames:''} across {captureLocation(data.kind,hosts)}. {demo?
              'Did the document reach the file server? Follow the records from the first process to the final write.':
              session?'Compare the reconstruction with '+session.metrics.total.toLocaleString()+(data.kind==='lab'?' separately logged ':' independently labeled ')+(session.metrics.total===1?'action.':'actions.'):
              total?'Review the evidence behind each finding.':'Browse the recorded activity and check its source and limitations.'}</p>
            <div className="rv-actions">
              {total>0?<button className="rv-solid" onClick={toggle}><Play size={15} fill="currentColor"/>Replay case</button>:
                <a className="rv-solid" href={endpoint('Timeline')}>Inspect records<ArrowUpRight size={16}/></a>}
              {session?<a className="rv-text" href={endpoint('Evaluation')}>View evaluation<ArrowRight size={17}/></a>:
              !!available.length && <button className="rv-text" onClick={()=>pick(available[0])}>
                {available.length===1?'Explore '+activeNames:'Explore layers'}<ArrowRight size={17}/>
              </button>}
            </div>
          </div>:mode===1?<div>
            <div className="rv-eyebrow"><Layers size={15}/> Evidence layer <span>/</span> {pad(layer+1)} · {available.length} available</div>
            <h1>{names[layer]}</h1>
            <p className="rv-tagline">{count.toLocaleString()} {count===1?'observation':'observations'}</p>
            <p>{demo?explanation[layer]:descriptions[layer]}</p>
            <div className="rv-actions">
              <a className="rv-solid" href={endpoint('Timeline',{source:sources[layer]})}>Inspect records<ArrowUpRight size={16}/></a>
              {available.length>1?<><button className="rv-icon" aria-label="Previous layer" onClick={()=>cycle(-1)}><ChevronLeft size={18}/></button>
              <button className="rv-icon" aria-label="Next layer" onClick={()=>cycle(1)}><ChevronRight size={18}/></button></>:
                <a className="rv-text" href={endpoint('Evidence')}>View source<ArrowRight size={17}/></a>}
            </div>
          </div>:finding&&<div>
            <div className="rv-eyebrow"><ScanLine size={16}/>Finding {pad(index+1)} <span>/</span> {finding.assessment}</div>
            <h1 className="rv-action-title">{label(finding.action)}</h1>
            <p className="rv-tagline">{finding.object}</p>
            <div className="rv-stamp">{finding.host} {finding.peer&&' → '+finding.peer} · {clock(finding.utc,finding.precision)} {finding.utc?'UTC':''}</div>
            <p>{finding.rationale}</p>
            <div className="rv-actions">
              <a className="rv-solid" href={endpoint('Findings',{id:finding.finding_id})}>View {finding.event_ids.length} {finding.event_ids.length===1?'record':'records'}<ArrowUpRight size={16}/></a>
              <button className="rv-text" onClick={toggle}>{playing?'Pause':index===total-1?'Restart':'Resume'}{playing?<Pause size={15}/>:<Play size={15}/>}</button>
            </div>
          </div>}
        </div>
        <div className="rv-tools">
          <Mouse size={14}/><span>Drag to rotate</span>
          <button title="Reset orientation" aria-label="Reset orientation" onClick={()=>setReset(v=>v+1)}><RotateCcw size={15}/></button>
          <button title={motion?'Stop motion':'Start motion'} aria-label={motion?'Stop motion':'Start motion'} onClick={()=>setMotion(v=>!v)}>{motion?<CirclePause size={16}/>:<CirclePlay size={16}/>}</button>
        </div>
      </div>
      <div className="rv-player">
        <div className="rv-case">
          <div><i/>{data.case_id}<span>/</span>{date(data.first_utc)}</div>
          <strong>{data.title}</strong>
        </div>
        {total>0?<><div className="rv-transport">
          <button aria-label="Previous finding" onClick={()=>seek(mode===2?index-1:total-1)}><SkipBack size={15} fill="currentColor"/></button>
          <button className="rv-go" aria-label={playing?'Pause case':'Play case'} onClick={toggle}>{playing?<Pause size={16} fill="currentColor"/>:<Play size={16} fill="currentColor"/>}</button>
          <button aria-label="Next finding" onClick={()=>seek(mode===2?index+1:0)}><SkipForward size={15} fill="currentColor"/></button>
        </div>
        <div className="rv-scrubber">
        {strip.compact&&<label className="rv-range">
          <span>Finding {index+1} / {total}</span>
          <input type="range" aria-label="Jump to finding" min="1" max={total} value={index+1}
            onChange={e=>seek(e.target.valueAsNumber-1)}/>
        </label>}
        <div className="rv-strip" aria-label="Findings in time order">
          {data.findings.slice(strip.start,strip.end).map((item,i)=><button key={item.finding_id} ref={index===strip.start+i?selected:undefined}
            aria-pressed={mode===2&&index===strip.start+i} onClick={()=>seek(strip.start+i)} title={item.object}>
            <span>{clock(item.utc,item.precision)}</span>
            <b><i/></b>
            <strong>{label(item.action)}</strong>
          </button>)}
        </div></div></>:<div className="rv-source-summary">
          <div><span>Available sources</span><strong>{activeNames||'None'}</strong></div>
          <div><span>Inferred actions</span><strong>None</strong></div>
          <a className="rv-text" href={endpoint('Evidence')}>Evidence details<ArrowRight size={15}/></a>
        </div>}
      </div>
    </div>
  </div>
}
