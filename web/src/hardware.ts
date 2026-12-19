import * as T from 'three'
import {RoomEnvironment} from 'three/examples/jsm/environments/RoomEnvironment.js'
import {boardArt} from './boardArt'

export type Point = {x:number,y:number}
export type RigState = {focus:number[], motion:boolean, reset:number}
export const sources=['windows','memory','network','disk']
const rim=[[-1.72,1.95],[1.72,1.95],[1.95,1.72],[1.95,-1.72],
  [1.72,-1.95],[-1.72,-1.95],[-1.95,-1.72],[-1.95,1.72]].map(([x,y])=>new T.Vector2(x,y))

function chipArt(){
  const image=document.createElement('canvas')
  image.width=image.height=512
  const g=image.getContext('2d')!
  const fill=g.createLinearGradient(0,0,512,400)
  fill.addColorStop(0,'#122522')
  fill.addColorStop(.5,'#30494b')
  fill.addColorStop(1,'#071214')
  g.fillStyle=fill
  g.fillRect(0,0,512,512)
  for(let i=0;i<512;i+=2){
    g.fillStyle=i%6?'#ffffff09':'#00000021'
    g.fillRect(0,i,512,1)
  }
  g.fillStyle='#89ffdc'
  g.translate(112,100)
  g.scale(8,8)
  g.fill(new Path2D('M3 10 13 29H19L9 10ZM12 4L22 23L25 17L18 4ZM22 4L27.5 14L33 4Z'))
  g.resetTransform()
  g.fillStyle='#edfff8'
  g.textAlign='center'
  g.font='bold 24px monospace'
  g.fillText('R E V E N A N T',256,397)
  g.fillRect(32,32,15,15)
  return image
}

function texture(image:HTMLCanvasElement){
  const tex=new T.CanvasTexture(image)
  tex.colorSpace=T.SRGBColorSpace
  tex.anisotropy=4
  return tex
}

function halo(){
  const img=document.createElement('canvas')
  img.width=img.height=128
  const g=img.getContext('2d')!
  const gradient=g.createRadialGradient(64,64,0,64,64,64)
  gradient.addColorStop(0,'#befff1')
  gradient.addColorStop(.1,'#56ffd7c0')
  gradient.addColorStop(.47,'#04fab838')
  gradient.addColorStop(1,'#00ffad00')
  g.fillStyle=gradient
  g.fillRect(0,0,128,128)
  return texture(img)
}

type Part=[number,number,number,number,number,number]
function fit(group:T.Group,geo:T.BufferGeometry,material:T.Material,items:Part[]){
  const batch=new T.InstancedMesh(geo,material,items.length)
  const obj=new T.Object3D()
  items.forEach(([x,y,z,w,h,d],i)=>{
    obj.position.set(x,y,z)
    obj.scale.set(w,h,d)
    obj.updateMatrix()
    batch.setMatrixAt(i,obj.matrix)
  })
  group.add(batch)
}

function board(image:HTMLCanvasElement,chip:T.Texture,glow:T.Texture){
  const group=new T.Group()
  const metal=(color:number,metalness=.74,roughness=.29)=>new T.MeshStandardMaterial({color,metalness,roughness})
  const slab=new T.ExtrudeGeometry(new T.Shape(rim),{
    depth:.086,bevelThickness:.022,bevelSize:.019,bevelSegments:3
  })
  slab.rotateX(-Math.PI/2)
  const body=new T.Mesh(slab,metal(0x344d50))
  body.position.y=-.109
  group.add(body)
  function plate(size:number,y:number,map:T.Texture){
    const mesh=new T.Mesh(new T.PlaneGeometry(size,size),
      new T.MeshStandardMaterial({map,metalness:.36,roughness:.39,alphaTest:.5}))
    mesh.rotation.x=-Math.PI/2
    mesh.position.y=y
    group.add(mesh)
    return mesh
  }
  const face=plate(3.9,0,texture(image))
  const processor=plate(1.14,.215,chip)
  processor.material.emissiveMap=chip
  processor.material.emissive.setHex(0x8eb8b2)
  const track=new T.BufferGeometry().setFromPoints(rim.map(p=>new T.Vector3(p.x*1.01,-.056,p.y*1.01)))
  const edge=new T.LineBasicMaterial({color:0x70ffda,transparent:true})
  group.add(new T.LineLoop(track,edge))
  const stripe=new T.LineLoop(track,new T.LineBasicMaterial({color:0xc6eee7,transparent:true,opacity:.54}))
  stripe.position.y=.05
  group.add(stripe)
  const silver:Part[]=[[0,.16,0,1.2,.105,1.2]],black:Part[]=[[0,.053,0,1.36,.103,1.36]]
  const gold:Part[]=[],lights:Part[]=[],posts:Part[]=[]
  for(const s of [-1,1]){
    for(let k=0;k<26;k++){
      const a=(k-12.5)*.048
      gold.push([s*.7,.035,a,.108,.034,.019],[a,.035,s*.7,.019,.034,.108])
    }
    for(let k=0;k<5;k++){
      const a=(k-2)*.55
      black.push([a,.056,s*1.45,.41,.102,.27])
      for(let t=-3;t<=3;t++)silver.push([a+t*.05,.027,s*1.45,.021,.04,.34])
    }
    for(let k=0;k<22;k++)gold.push([s*1.873,.012,(k-10.5)*.098,.135,.02,.052])
    for(const t of [-1,1]){
      posts.push([s*1.69,.033,t*1.69,.093,.082,.093])
      black.push([s*1.69,.08,t*1.69,.121,.011,.026])
      for(let k=0;k<6;k++){
        const a=t*(.48+k*.126)
        black.push([s*1.47,.04,a,.24,.076,.085])
        silver.push([s*1.47,.028,a,.29,.039,.085])
      }
    }
    for(let k=0;k<4;k++)lights.push([s*(1.12+k*.1),-.056,s*1.98,.063,.046,.022])
    for(const [x,z] of [[s*1.95,-s*.86],[s*1.23,s*1.96],[s*1.67,s*1.67]]){
      const spot=new T.Sprite(new T.SpriteMaterial({map:glow,transparent:true,depthWrite:false,blending:T.AdditiveBlending}))
      spot.position.set(x,.082,z)
      spot.scale.setScalar(.5)
      group.add(spot)
    }
  }
  const unit=new T.BoxGeometry()
  fit(group,unit,metal(0x122125,.54,.39),black)
  fit(group,unit,metal(0xaeccca,.9,.23),silver)
  fit(group,unit,metal(0xd7ae74,.8),gold)
  fit(group,unit,new T.MeshBasicMaterial({color:0x77ffcd}),lights)
  fit(group,new T.CylinderGeometry(1,1,1,18),metal(0x9ebebb),posts)
  const wash=new T.Mesh(new T.PlaneGeometry(5.65,5.65),new T.MeshBasicMaterial({
    map:glow,transparent:true,opacity:.15,blending:T.AdditiveBlending,depthWrite:false
  }))
  wash.rotation.x=-Math.PI/2
  wash.position.y=.24
  group.add(wash)
  return {group,body,face,edge,wash}
}

function connections(group:T.Group){
  const vertices:number[]=[],streams:T.Vector3[]=[]
  for(const x of [-1.69,1.69])for(const z of [-1.69,1.69]){
    for(let j=-2;j<=2;j++){
      const xx=x+j*.036
      vertices.push(xx,-1.48,z,xx,1.48,z)
      for(let i=0;i<4;i++)streams.push(new T.Vector3(xx,0,z))
    }
  }
  const geo=new T.BufferGeometry()
  geo.setAttribute('position',new T.Float32BufferAttribute(vertices,3))
  group.add(new T.LineSegments(geo,new T.LineDashedMaterial({
    color:0x84ffce,dashSize:.04,gapSize:.048,transparent:true,opacity:.31
  })).computeLineDistances())
  const dots=new T.Points(new T.BufferGeometry().setFromPoints(streams),new T.PointsMaterial({
    color:0xaaffef,size:1.9,sizeAttenuation:false,transparent:true,opacity:.86
  }))
  group.add(dots)
  return dots.geometry.attributes.position
}

export function mountRig(canvas:HTMLCanvasElement,state:()=>RigState,choose:(layer:number)=>void,position:(points:Point[])=>void){
  const images=sources.map((_,i)=>boardArt(i)),chipImage=chipArt()
  const context=canvas.getContext('webgl2',{alpha:true,antialias:true,powerPreference:'low-power'})
  const renderer=context ? new T.WebGLRenderer({canvas,context,alpha:true,antialias:true}) : null
  const fallback=renderer?null:canvas.getContext('2d')
  const scene=new T.Scene()
  const camera=new T.OrthographicCamera(-4,4,3,-3,.1,60)
  camera.position.z=12
  camera.updateMatrixWorld()
  const model=new T.Group()
  scene.add(model)
  let env:T.WebGLRenderTarget|undefined
  if(renderer){
    const pmrem=new T.PMREMGenerator(renderer)
    const room=new RoomEnvironment()
    env=pmrem.fromScene(room,.04)
    scene.environment=env.texture
    scene.environmentIntensity=.68
    room.dispose()
    pmrem.dispose()
  }
  const chip=texture(chipImage),glow=halo()
  const boards=images.map(img=>board(img,chip,glow))
  boards.forEach((b,i)=>{b.group.position.y=(1.5-i)*.95;model.add(b.group)})
  const flux=connections(model)
  scene.add(new T.HemisphereLight(0xcefcff,0x556467,1.4))
  const key=new T.DirectionalLight(0xf5ffff,2.7)
  key.position.set(-4,7,4)
  scene.add(key)
  const accent=new T.DirectionalLight(0x42ffdc,3.8)
  accent.position.set(2,2,-6)
  scene.add(accent)
  const particles:number[]=[]
  for(let i=0;i<640;i++)particles.push(Math.sin(i*32.61)*4.8,Math.cos(i*9.2)*3.7,Math.cos(i*53.48)*4)
  const dust=new T.Points(new T.BufferGeometry().setAttribute('position',new T.Float32BufferAttribute(particles,3)),
    new T.PointsMaterial({size:1.15,sizeAttenuation:false,transparent:true,opacity:.34,color:0xaaffeb}))
  scene.add(dust)
  let width=0,height=0,scale=1,dpr=1,dirty=true
  function resize(){
    width=canvas.clientWidth||1
    height=canvas.clientHeight||1
    dpr=Math.min(1.65,devicePixelRatio)
    scale=Math.min(width/7.5,height/5.95)
    camera.left=-width/(2*scale)
    camera.right=-camera.left
    camera.top=height/(2*scale)
    camera.bottom=-camera.top
    camera.updateProjectionMatrix()
    if(renderer){
      renderer.setPixelRatio(dpr)
      renderer.setSize(width,height,false)
    }else{
      canvas.width=width*dpr
      canvas.height=height*dpr
    }
    dirty=true
  }
  const observer=new ResizeObserver(resize)
  observer.observe(canvas)
  resize()
  const raycaster=new T.Raycaster()
  let yaw=-.59,tilt=.47,targetYaw=yaw,targetTilt=tilt,userRotated=false
  let down:{x:number,y:number,yaw:number,tilt:number}|null=null
  let time=0,previous=0,frame=0,oldKey='',oldReset=0
  let centers:Point[]=[]
  const hit=(e:PointerEvent)=>{
    const rect=canvas.getBoundingClientRect()
    const x=e.clientX-rect.left,y=e.clientY-rect.top
    if(fallback)return centers.findIndex(p=>Math.abs(p.y-y)<scale*.42&&Math.abs(x-p.x)<scale*2.05)
    raycaster.setFromCamera(new T.Vector2(x/width*2-1,1-y/height*2),camera)
    const obj=raycaster.intersectObjects(boards.map(b=>b.body),false)[0]?.object
    return boards.findIndex(b=>b.body===obj)
  }
  canvas.onpointerdown=e=>{
    if(e.button!==0)return
    down={x:e.clientX,y:e.clientY,yaw:targetYaw,tilt:targetTilt}
    canvas.setPointerCapture(e.pointerId)
    canvas.style.cursor='grabbing'
  }
  canvas.onpointermove=e=>{
    if(!down){
      canvas.style.cursor=hit(e)>=0?'pointer':'grab'
      return
    }
    const dx=e.clientX-down.x,dy=e.clientY-down.y
    if(Math.abs(dx)+Math.abs(dy)<5)return
    userRotated=true
    targetYaw=down.yaw+dx*.009
    targetTilt=T.MathUtils.clamp(down.tilt+dy*.006,.16,.85)
    dirty=true
  }
  canvas.onpointerup=e=>{
    if(down&&Math.hypot(e.clientX-down.x,e.clientY-down.y)<5){
      const layer=hit(e)
      if(layer>=0)choose(layer)
    }
    down=null
    canvas.style.cursor='grab'
  }
  canvas.onpointercancel=()=>{down=null}
  function project(point:T.Vector3){
    const p=point.project(camera)
    return {x:(p.x+1)*width/2,y:(1-p.y)*height/2}
  }
  const bright=new T.Color(0xffffff),dim=new T.Color(0x608087)
  function draw(ms:number){
    frame=requestAnimationFrame(draw)
    const input=state()
    if(document.hidden||ms-previous<(down?15:31))return
    const dt=Math.min(.066,(ms-previous)/1000)
    previous=ms
    const signature=input.focus.join()+':'+input.motion+':'+input.reset
    if(signature!==oldKey){
      dirty=true
      if(oldReset!==input.reset){
        targetYaw=-.59
        targetTilt=.47
        userRotated=false
        oldReset=input.reset
      }
      oldKey=signature
    }
    if(!input.motion&&!dirty)return
    dirty=false
    const ease=input.motion?1-Math.exp(-dt*6):1
    if(input.motion)time+=dt
    const focus=input.focus
    const solo=focus.length===1
    const drift=userRotated?0:Math.sin(time*.23)*.09+(solo ? .11*focus[0] : 0)
    yaw+=(targetYaw+drift-yaw)*ease
    tilt+=(targetTilt+(solo?-.06:0)-tilt)*ease
    model.rotation.set(tilt,yaw,0)
    model.position.x=-.35
    model.position.y=.14+.04*Math.sin(time*.77)
    // Reserve room above the model as the full diagonal comes into view.
    const depth=3.9*(Math.abs(Math.cos(yaw))+Math.abs(Math.sin(yaw)))
    const extent=depth*Math.sin(tilt)+(solo?3.36:2.98)*Math.cos(tilt)
    model.scale.setScalar(Math.min(1,5.23/extent))
    dust.rotation.y=time*.021
    boards.forEach((b,i)=>{
      const active=focus.includes(i)
      const spread=solo ? (i===focus[0] ? 0 : i<focus[0] ? .24 : -.24) : 0
      b.group.position.y+=((1.5-i)*.95+spread-b.group.position.y)*ease
      b.group.position.z+=((active ? .16 : 0)-b.group.position.z)*ease
      b.edge.opacity=(!focus.length||active)?1:.26
      b.wash.material.opacity=active ? .48+.08*Math.sin(time*2) : .09
      b.face.material.color.lerp(!focus.length||active?bright:dim,ease)
    })
    for(let i=0;i<flux.count;i++)flux.setY(i,((i*1.881+time*(.5+i%3*.22))%2.9)-1.45)
    flux.needsUpdate=true
    scene.updateMatrixWorld()
    centers=boards.map(({group})=>project(group.localToWorld(new T.Vector3())))
    position(boards.map(({group})=>{
      const points=rim.map(v=>project(group.localToWorld(new T.Vector3(v.x,0,v.y))))
      return points.reduce((a,b)=>a.x>b.x?a:b)
    }))
    if(renderer)renderer.render(scene,camera)
    else if(fallback){
      // Orthographic software projection for browsers without a WebGL context.
      const g=fallback
      g.resetTransform()
      g.clearRect(0,0,canvas.width,canvas.height)
      const step=scale*model.scale.x*3.9/1024*dpr
      for(let i=3;i>=0;i--){
        const p=centers[i]
        const c=Math.cos(yaw),s=Math.sin(yaw),t=Math.sin(tilt)
        g.setTransform(c*step,-s*step*t,s*step,c*step*t,p.x*dpr,p.y*dpr)
        g.globalAlpha=focus.length&&!focus.includes(i) ? .62 : 1
        g.shadowColor='#42e8bfaa'
        g.shadowBlur=12
        g.fillStyle='#245859'
        const path=new Path2D('M60 0H964L1024 60V964L964 1024H60L0 964V60Z')
        g.save()
        g.translate(-512+s*55,-512+c*55)
        g.fill(path)
        g.restore()
        g.translate(-512,-512)
        g.drawImage(images[i],0,0)
        g.strokeStyle='#6fefce'
        g.lineWidth=4
        g.stroke(path)
        g.shadowBlur=0
        g.fillStyle='#b3c4c8'
        g.fillRect(354,354,316,316)
        g.drawImage(chipImage,360,360,304,304)
      }
    }
  }
  draw(performance.now()+40)
  return ()=>{
    cancelAnimationFrame(frame)
    observer.disconnect()
    canvas.onpointerdown=canvas.onpointermove=canvas.onpointerup=canvas.onpointercancel=null
    scene.traverse(item=>{
      if(item instanceof T.InstancedMesh)item.dispose()
      if(item instanceof T.Mesh||item instanceof T.Line||item instanceof T.Points||item instanceof T.Sprite){
        item.geometry.dispose()
        item.material.map?.dispose()
        item.material.dispose()
      }
    })
    env?.dispose()
    renderer?.dispose()
  }
}
