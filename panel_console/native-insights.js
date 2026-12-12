/* Extend mounted module views without replacing their controls or polling loops. */
(()=>{
 const P=Presentation,number=document.body.dataset.module,host=document.querySelector('main');if(!host)return;
 const section=P.el(host,'section',null,'panel insights-panel');host.prepend(section);
 const heading=P.el(section,'h2','Evidence and observation health');const content=P.el(section,'div');
 if(number==='5')host.before(section);
 const original=window.fetch;let busy=false,lastPayload=null;
 let monitorSlots=null;
 if(number==='2'){
  // Fixed slots prevent out-of-order HTTP replies from moving whole panels.
  const health=P.el(content,'div',null,'cards health-summary');
  P.metric(health,'Capture sources','Waiting','Collector coverage');P.metric(health,'Analysis freshness','Waiting','Latest processed capture');
  const rate=P.el(content,'div',null,'connection-rate');P.metric(rate,'Connection starts / second','Waiting','Captured-time window');
  const protocols=P.el(content,'div',null,'protocol-summary');P.el(protocols,'h3','Protocol participation in displayed flows');const bars=P.el(protocols,'div',null,'protocol-bars');
  P.el(protocols,'p','Counts cover the displayed connection page; they are not packet counts or packets per second.');
  const loss=P.el(content,'div',null,'loss-note');P.el(loss,'p','Measured capture loss requires an expected-packet denominator. Integrity findings are separate. Packet PPS is unavailable from connection summaries.');
  monitorSlots={health,rate,bars};
 }
 function lossNote(){P.el(content,'p','Capture loss: unmeasured unless a separate recording check supplies expected and captured packet counts. Collector health and parser integrity findings are shown separately.','inline-note')}
 window.fetch=async(...args)=>{const response=await original(...args);const url=String(args[0]);if(response.ok&&/\/api\/(status|summary|flows|assets)(\?|$)/.test(url)){
  response.clone().json().then(data=>{lastPayload={url,data};draw(url,data)}).catch(()=>{});
 }return response};
 function draw(url,data){
  if(busy)return;busy=true;try{
   if(number==='2'){
    if(url.includes('/status')){const values=monitorSlots.health.querySelectorAll('b');values[0].textContent=data.capture_sources?.length??'Unavailable';values[1].textContent=data.captures?.length?new Date(Math.max(...data.captures.map(c=>c.processed_at||0))*1000).toLocaleTimeString():'Unavailable'}
    if(url.includes('/flows')&&data.records){const counts={};for(const f of data.records){const label=f.evidence?.length?Array.from(new Set(f.evidence.map(e=>e.protocol))).sort().join(', '):f.service||f.transport||'Unidentified';counts[label]=(counts[label]||0)+1}
     const existing=new Map(Array.from(monitorSlots.bars.children).map(n=>[n.dataset.protocol,n]));
     for(const name of Object.keys(counts).sort()){let row=existing.get(name);if(!row){row=P.el(monitorSlots.bars,'div',null,'protocol-count');row.dataset.protocol=name;P.el(row,'span',name);P.el(row,'meter');P.el(row,'b')}const meter=row.querySelector('meter');meter.max=Math.max(1,data.records.length);meter.value=counts[name];row.querySelector('b').textContent=counts[name];existing.delete(name)}for(const row of existing.values()){row.querySelector('meter').value=0;row.querySelector('b').textContent='0'}
    }
    if(url.includes('/summary')&&Number.isFinite(data.window_end)){const seconds=data.window_seconds||60;monitorSlots.rate.querySelector('b').textContent=(data.endpoints.reduce((n,e)=>n+e.connections,0)/seconds).toFixed(2);monitorSlots.rate.querySelector('small').textContent=seconds+' captured-second window; latest endpoint summary'}
   }
   if(number==='3'&&url.includes('/assets?')&&data.records){content.replaceChildren();const g=P.el(content,'div',null,'cards');P.metric(g,'Observed addresses',data.total??data.records.length,'Selected query; not a count of physical devices');P.metric(g,'Registry associations on page',data.records.filter(a=>P.records(a).length).length,'Current inventory page only');P.metric(g,'Distinct configured roles on page',new Set(data.records.flatMap(a=>P.records(a).map(r=>r.role))).size,'Registry context');const link=P.el(content,'button','Inspect silent nodes and recording checks','btn');link.onclick=()=>document.querySelector('[data-view="health"]')?.click();P.el(content,'p','Configured but unobserved nodes appear in Evidence and health. Registry association and protocol evidence are independent.');}
   if(number==='5'&&url.includes('/summary')){content.replaceChildren();P.el(content,'p','Observer responded at '+new Date().toLocaleTimeString()+'. Zero alert entries indicate no recorded detections, not proof that traffic is benign.');P.el(content,'p','SMB: experimental. Reliable encrypted-SMB ransomware discrimination has not been established.');const link=P.el(content,'a','Active profile and enabled detectors');link.href='/?run=live&page=methods';link.target='_top'}
  }finally{busy=false}
 }
 if(number==='1')section.remove();
 // One actionable outage message; retain native detailed health tables.
 const connection=document.querySelector('.module-connection');
 if(connection)new MutationObserver(()=>{if(!connection.hidden){for(const selector of ['#notice','#error']){const n=document.querySelector(selector);if(n&&/unavailable|offline|unable to load/i.test(n.textContent))n.hidden=true}}}).observe(connection,{attributes:true,childList:true});
 if(number==='5'){
  const profilePanel=P.el(host,'section',null,'panel insights-panel');host.before(profilePanel);P.el(profilePanel,'h2','Active detector profile');
  fetch('/api/methods?run=live').then(r=>{if(!r.ok)throw Error();return r.json()}).then(methods=>{if(!profilePanel.querySelector('h2'))return;for(const m of methods){const d=P.el(profilePanel,'details');d.dataset.key=m.id;P.el(d,'summary',m.name+' · '+m.status);P.el(d,'p',m.decision);P.el(d,'p','Validation: '+m.validation)}P.el(profilePanel,'p','Severity is categorical prioritisation; it is separate from packet counts, CUSUM and any future risk score.')}).catch(()=>{});
 }
 if(number==='2'){
  const oldDetail=detail;let pinnedDetail=null;
  detail=function(){const flow=records.find(r=>r.flow_id===selected),scope=document.querySelector('#scope').value,p=document.querySelector('#detail');
   if(pinnedDetail?.id===selected&&pinnedDetail.scope===scope){
    if(!flow){p.hidden=false;if(!p.querySelector('[data-retained-selection]')){const n=P.el(p,'p','Selected flow retained for inspection; it is outside the latest displayed page.');n.dataset.retainedSelection='true'}return}
    if(pinnedDetail.body===JSON.stringify(flow)){p.querySelector('[data-retained-selection]')?.remove();return}
   }
   oldDetail();if(!flow){pinnedDetail=null;return}
   pinnedDetail={id:selected,scope,body:JSON.stringify(flow)};
   const a=P.el(p,'a','Download verified original flow capture (if retained)');a.href='/api/flow-capture?'+new URLSearchParams({scope:flow.scope,capture:flow.capture_id});a.download='';P.el(p,'p','Capture download requires matching scope and SHA-256. An expired original returns unavailable.');
  };
  const endpoint=new URLSearchParams(location.search).get('endpoint'),input=document.querySelector('#search');
  if(endpoint&&input){input.value=endpoint;input.dispatchEvent(new Event('input',{bubbles:true}))}
 }
 if(number==='3'){
  section.remove();
  const filter=P.el(document.querySelector('#inventory .toolbar'),'select');filter.setAttribute('aria-label','Hospital segment');for(const name of ['all','staff','medical','services','scenario','other'])P.el(filter,'option',name==='all'?'All segments':name).value=name;
  const previous=window.fetch;
  window.fetch=async(...args)=>{
   const url=new URL(String(args[0]),location.href);
   if(filter.value==='all'||!url.pathname.endsWith('/api/assets')||url.searchParams.get('limit')!=='25')return previous(...args);
   const start=Number(url.searchParams.get('offset')||0),all=[];url.searchParams.set('limit','200');let cursor=0,body;
   do{url.searchParams.set('offset',String(cursor));const response=await previous(url.href,args[1]);if(!response.ok)return response;body=await response.json();all.push(...body.records);cursor=body.next_offset;}while(cursor!==null);
   const matches=all.filter(a=>P.segment(a.ip)===filter.value);
   return new Response(JSON.stringify({...body,records:matches.slice(start,start+25),total:matches.length,next_offset:start+25<matches.length?start+25:null}),{headers:{'Content-Type':'application/json'}});
  };
  filter.onchange=()=>{offset=0;inventory().catch(error=>{document.querySelector('#error').textContent=error.message})};
 }
})();

/* Keep the first screen focused; detailed evidence remains reachable. */
(()=>{
 const P=Presentation,n=document.body.dataset.module,host=document.querySelector('main');
 if(n==='1')document.querySelector('#activityTitle')?.closest('section')?.removeAttribute('hidden');
 if(n==='2'){
  const metrics=host.querySelector(':scope > .metrics'),health=host.querySelector('.health-summary'),rate=host.querySelector('.connection-rate');
  if(health&&rate){health.append(rate);for(const metric of Array.from(metrics?.children||[]).slice(0,2))health.append(metric);if(metrics)metrics.hidden=true}
  const loss=host.querySelector('.loss-note');if(loss){const details=P.el(loss.parentElement,'details');P.el(details,'summary','Measurement details');details.append(loss)}
 }
 if(n==='4'){
  host.querySelector('.insights-panel')?.remove();const tabs=document.querySelector('.native-tabs');for(const b of tabs.querySelectorAll('[data-view]'))if(b.dataset.view!=='classification')b.remove();
  const section=document.querySelector('#classification'),live=section.firstElementChild,report=section.lastElementChild;report.hidden=true;
  const current=tabs.querySelector('[data-view="classification"]');current.textContent='Current assessments';const evaluation=P.el(tabs,'button','Labeled evaluation','btn');
  function view(showReport){live.hidden=showReport;report.hidden=!showReport;current.setAttribute('aria-current',showReport?'false':'page');evaluation.setAttribute('aria-current',showReport?'page':'false')}
  current.addEventListener('click',()=>view(false));evaluation.onclick=()=>view(true);
 }
 if(n==='5'){
  const panels=Array.from(document.querySelectorAll('.insights-panel')),health=panels[0],profile=panels[1];
  if(health){health.hidden=true}if(profile){profile.replaceChildren();profile.classList.add('compact-profile');const text=P.el(profile,'span','Loading detector profile…');
   const methods=P.el(profile,'a','Detection methods');methods.href='/?run=live&page=methods';methods.target='_top';
   const details=P.el(profile,'details');P.el(details,'summary','SMB: experimental');P.el(details,'p','Reliable encrypted-SMB ransomware discrimination is not established.');
   fetch('/api/methods?run=live').then(r=>r.json()).then(rows=>{text.textContent=(rows[0]?.profile||'Profile unavailable')+' · '+rows.filter(r=>r.enabled).length+' detectors enabled'}).catch(()=>{text.textContent='Detector profile unavailable'});
  }
 }
})();
