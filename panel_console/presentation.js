/* Shared display semantics; no detector or registry decisions are changed here. */
window.Presentation=(()=>{
 const medical=new Set(['pump','modality','ultrasound','monitor','lab_analyzer','mri','xray','ventilator','dialysis','ecg']);
 const el=(p,t,text,cls)=>{const n=document.createElement(t);if(text!=null)n.textContent=text;if(cls)n.className=cls;p.append(n);return n};
 function segment(ip){return /^10\.77\.10\./.test(ip)?'staff':/^10\.77\.20\./.test(ip)?'medical':/^10\.77\.30\./.test(ip)?'services':/^10\.77\.90\./.test(ip)?'scenario':'other'}
 function records(a){return (a.configured||a.registry)?.records||[]}
 function group(a){return records(a).some(r=>medical.has(r.role))?'Medical candidates':records(a).some(r=>['workstation','vendor','pacs','ehr'].includes(r.role))?'Workstations and services':'Other observed addresses'}
 function reason(c){const r=c?.reason||'';return /shared_|ambiguous/.test(r)?'Ambiguous evidence':/no_supported/.test(r)?'No supported clinical workflow':/no_verified|insufficient|unavailable|awaiting/.test(r)?'Insufficient evidence':r==='two_accepted_exchanges'?'Two accepted clinical exchanges':r.replaceAll('_',' ')||'Assessment unavailable'}
 function tone(s){return /critical|failed|missed|error/i.test(s)?'alert':/unknown|ambiguous|insufficient|unavailable|pending|unmeasured|historical|unverified/i.test(s)?'warn':/success|detected|verified|passed/i.test(s)?'success':'neutral'}
 function metric(p,label,value,explanation){const n=el(p,'div',null,'metric');el(n,'span',label);el(n,'b',value);el(n,'small',explanation);return n}
 function summary(p,assets){const groups=['Medical candidates','Workstations and services','Other observed addresses'];const g=el(p,'div',null,'cards');for(const name of groups){const rows=assets.filter(a=>group(a)===name),known=rows.filter(a=>a.classification?.category&&a.classification.category!=='unknown').length;if(!rows.length)continue;metric(g,name,rows.length,name==='Medical candidates'?known+' / '+rows.length+' assigned a supported category':'Separate from medical classification coverage')}el(p,'p','Classification coverage is not accuracy.','inline-note')}
 function chart(p,title,series,unit,markers=[]){
  const figure=el(p,'figure',null,'evidence-chart');el(figure,'figcaption',title+' · '+unit);
  const points=series.flatMap(s=>s.points).filter(p=>Number.isFinite(p[0])&&Number.isFinite(p[1]));
  if(!points.length){el(figure,'p','No measurements supplied for this recording.');return}
  const lo=Math.min(...points.map(p=>p[0])),hi=Math.max(lo+1,...points.map(p=>p[0])),max=Math.max(1,...points.map(p=>p[1]));
  const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg');svg.setAttribute('viewBox','0 0 760 190');svg.setAttribute('role','img');svg.setAttribute('aria-label',title+'; '+unit);figure.append(svg);
  function shape(t,a,text){const n=document.createElementNS(ns,t);Object.entries(a).forEach(([k,v])=>n.setAttribute(k,v));if(text!=null)n.textContent=text;svg.append(n);return n}
  for(let i=0;i<4;i++){const y=150-i*40;shape('line',{x1:48,x2:740,y1:y,y2:y,stroke:'#dfe7ed'});shape('text',{x:2,y:y+4,'font-size':12},(max*i/3).toFixed(1))}
  const colors=['#117d83','#386eb1','#bd8124','#a33d36'];series.forEach((s,i)=>{const pts=s.points.filter(p=>Number.isFinite(p[0])&&Number.isFinite(p[1]));shape('polyline',{points:pts.map(p=>(48+692*(p[0]-lo)/(hi-lo))+','+(150-120*p[1]/max)).join(' '),fill:'none',stroke:colors[i%4],'stroke-width':2});for(const p of pts){const n=shape('circle',{cx:48+692*(p[0]-lo)/(hi-lo),cy:150-120*p[1]/max,r:3,fill:colors[i%4]});const tip=document.createElementNS(ns,'title');tip.textContent=s.name+': '+p[1]+' at '+new Date(p[0]*1000).toISOString();n.append(tip)}el(figure,'span',s.name,'chart-key').style.color=colors[i%4]});
  for(const marker of markers.filter(m=>Number.isFinite(m.time)&&m.time>=lo&&m.time<=hi)){const x=48+692*(marker.time-lo)/(hi-lo);shape('line',{x1:x,x2:x,y1:20,y2:150,stroke:'#a33d36','stroke-dasharray':'4 4'});shape('text',{x:Math.min(x,650),y:15,'font-size':12},marker.label)}
  shape('text',{x:48,y:180,'font-size':12},new Date(lo*1000).toISOString().slice(11,19)+' UTC');shape('text',{x:630,y:180,'font-size':12},new Date(hi*1000).toISOString().slice(11,19)+' UTC');return figure;
 }
 function preserve(host,draw){const opened=new Set(Array.from(host.querySelectorAll('details[open]')).map(d=>d.dataset.key));draw();for(const d of host.querySelectorAll('details'))if(opened.has(d.dataset.key))d.open=true}
 return {el,segment,records,group,reason,tone,metric,summary,chart,preserve};
})();
