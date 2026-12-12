'use strict';
const $=id=>document.getElementById(id);
const pages={overview:'Overview',topology:'GNS3 topology',testbed:'Hospital testbed',monitor:'Passive monitoring',assets:'Asset inventory',classification:'Device classification',security:'Security alerts',methods:'Detection methods',evaluation:'Evaluation'};
const mods=['','', 'M1','M2','M3','M4','M5','M5',''];
const glyphs=['M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z','M8 2h8v5H8z M2 16h7v5H2z M15 16h7v5h-7z M12 7v5H5v4 M12 12h7v4','M3 3h18v13H3z M12 16v5 M7 21h10','M2 12h5l3-7 4 14 3-7h5','M3 4h18v16H3z M7 9h3 M12 9h6 M7 15h11','M12 2l9 4v6c0 5-5 9-9 11-5-2-9-6-9-11V6z','M3 7h18 M3 17h18 M8 4v6 M16 14v6','M4 3v17h17 M8 16v-5 M13 16V6 M18 16v-7'];
let selection={},run,activeLive,serial=0,names={},clockTimer;
let root=$('content');
const safeText=x=>x==null?'Unavailable':Array.isArray(x)?x.map(safeText).join(' · '):typeof x==='object'?Object.entries(x).map(([k,v])=>k+' = '+safeText(v)).join(' · '):String(x);
function utc(t){if(!t)return 'Unrecorded';const ms=Number(t)>0?Number(t)*1000:Date.parse(t);return Number.isFinite(ms)?new Date(ms).toISOString().replace('T',' ').replace('Z',' UTC'):'Unrecorded'}
function add(parent,tag,text,cls){const e=document.createElement(tag);if(text!==null&&text!==undefined)e.textContent=String(text);if(cls)e.className=cls;parent.append(e);return e}
function path(page,params={},key=selection.run){const q=new URLSearchParams({run:key,page});for(const [k,v] of Object.entries(params))if(v!=null&&v!=='')q.set(k,v);return '?'+q}
function link(p,label,page,params={},key=selection.run){const a=add(p,'a',label,'row-link');a.href=path(page,params,key);return a}
function button(p,title,fn){const b=add(p,'button',title,'btn');b.onclick=fn;return b}
function box(name,desc,p=root){const el=add(p,'section',null,'box');const head=add(el,'div',null,'card-head');const d=add(head,'div');add(d,'h2',name);if(desc)add(d,'p',desc,'muted');return el}
function more(p,name){const d=add(p,'details');add(d,'summary',name);return d}
function note(p,text){return add(p,'p',text,'inline-note')}
function badge(p,text){const s=String(text);return add(p,'span',s,'state '+(/unavailable|missed|insufficient|failed|no matching/i.test(s)?'alert':/unknown|stale|historical|pending|unmeasured/i.test(s)?'warn':/unverified|unobserved|disabled|outside|idle/i.test(s)?'neutral':''))}
function facts(p,items){const dl=add(p,'dl',null,'facts');for(const [k,v] of Object.entries(items)){if(v==null||v==='')continue;add(dl,'dt',k);add(dl,'dd',safeText(v))}return dl}
function cards(items){const grid=add(root,'div',null,'cards');for(const [k,v,desc] of items){const p=add(grid,'div',null,'metric');add(p,'span',k,'muted');add(p,'b',v);add(p,'small',desc)}}
function table(p,headers){const w=add(p,'div',null,'scroll'),t=add(w,'table'),h=add(add(t,'thead'),'tr');for(const name of headers)add(h,'th',name);return add(t,'tbody')}
function row(tb,items){const tr=add(tb,'tr');for(const v of items){const td=add(tr,'td');if(typeof v==='function')v(td);else td.textContent=safeText(v)}return tr}
function justify(p,title,value){const d=more(p,title);add(d,'code',value,'mono');button(d,'Copy',async ev=>{try{await navigator.clipboard.writeText(value);ev.target.textContent='Copied'}catch{ev.target.textContent='Select the text to copy'}})}
function download(p,key,title='Download original capture'){if(!key){note(p,'Original file unavailable locally');return}const a=add(p,'a',title,'row-link');a.href='/api/evidence?'+new URLSearchParams({run:selection.run,id:key});a.download=''}
function frames(p,values=[]){const d=more(p,values.length.toLocaleString()+' supporting frames');add(d,'code',values.join(', ')||'See event-time frame selector','mono')}
function bar(p){return add(p,'div',null,'links')}
async function api(url,opts){const r=await fetch(url,opts);const d=await r.json();if(!r.ok)throw Error(d.detail||d.error||'Service unavailable');return d}
function runQuery(url,extra={}){return url+'?'+new URLSearchParams({run:selection.run,...extra})}
function studies(p){const g=add(p,'div',null,'chipset');for(const k of ['hospital','external','udp']){const a=link(g,names[k],'evaluation',{},k);a.className='study-link';a.setAttribute('aria-current',String(k===selection.run))}}
function readiness(p,l){const tb=table(p,['Module / service','Status now','Last response','Latest session observation']);for(const s of l?.services||[])row(tb,[s.module+' · '+s.name,td=>badge(td,s.state),utc(s.last_response),td=>{add(td,'span',utc(s.last_data));if(s.last_data&&Date.now()/1000-s.last_data>300)badge(td,'Historical · over 5 min old')}]);if(!l)note(p,'Live service status unavailable. Saved evidence can still be inspected.')}
function moduleDirectory(){
 const p=box('Modules 1–5'),nav=add(p,'div',null,'module-directory');
 for(const [id,n] of Object.entries(modulePages)){
  const a=link(nav,'',id);a.className='module-entry';
  add(a,'small','Module '+n);add(a,'strong',pages[id]);add(a,'span',moduleDescriptions[n]);
 }
}
function overview(){moduleDirectory();const hasData=run.captures.some(c=>c.evidence);cards([['Observed inventory',run.assets.length||'—','Selected inventory snapshot'],['Grouped alerts',hasData?run.alerts.length:'—',hasData?'From this recording or study':'Capture unavailable'],['Captures',run.captures.filter(c=>c.evidence).length,'Originals available locally'],['Detector profile',run.profile.name,'Saved with selected results']]);
 const p=box('Recording overview',run.title);facts(p,{'Project':run.project_id||run.title,'Recording':run.recording,'Observation scope':run.scope,'Capture status':hasData?'Saved packet evidence available':'Capture unavailable','Latest recorded monitoring data':utc(run.health.monitor_last_recorded_epoch)});link(p,'Open study results','evaluation');
 const c=box('Clinical exchanges','Start with an acknowledged request and its original packet reference.');clinical(c,run.clinical.slice(0,2));
 readiness(box('Live service readiness','Current service probes are separate from this saved recording.'),activeLive);sources();}
function sources(){const p=box('Presenter evidence');const tb=table(p,['Source','Location','Availability']);for(const s of run.sources)row(tb,[s.label,s.path,td=>badge(td,s.available?(s.local_only?'Local-only file':'Repository artifact'):'Unavailable locally')])}
function clinical(p,items){if(!items.length){note(p,'No paired clinical exchanges supplied for this study.');return}const tb=table(p,['Protocol / workflow','Endpoints','Request → reply frames','Evidence']);for(const e of items){row(tb,[e.protocol+(e.protocol==='DICOM'?' · C-STORE success':' · AA acknowledgement'),e.sender+' → '+e.receiver,e.request.frames.join(', ')+' → '+e.reply.frames.join(', '),td=>{link(td,'Inspect exchange','monitor',{capture:e.capture_sha256,scope:e.scope||run.scope,asset:e.asset_id});}])}}
function topo(t){const p=box('Hospital network',t.project_name+' · '+t.mode);badge(p,t.project_state);facts(p,{'Project ID':t.project_id,'Source':t.source,'Last refresh':utc(t.refreshed_at)});add(p,'div',t.gateway.name+' · '+t.gateway.status,'core-node');const g=add(p,'div',null,'diagram');for(const s of t.segments){const c=add(g,'div',null,'segment');add(c,'h3',s.name[0].toUpperCase()+s.name.slice(1));add(c,'p',s.subnet,'mono');add(c,'p',s.switch+' · '+(s.gateway_ip||'isolated'));add(c,'small',s.nodes.length+' endpoints');const d=more(c,'Endpoints and capture links');for(const n of s.nodes){add(d,'strong',n.name);facts(d,{'Address':n.ip,'Node':n.status,'Capture link':n.capture,'Link state':n.link_status})}}note(p,t.note);if(selection.run!=='hospital'&&selection.run!=='live')note(p,'Reference hospital project. The selected study used a different observation network.')}
function testbed(){const p=box('Recorded scenario controls','Select a scenario to follow its controller receipt, packet corroboration and detector outcome.');if(selection.run==='external'){note(p,'External recordings have file-level scenario labels. No hospital controller receipt accompanies them.');link(p,'Open external evaluation','evaluation');return}
 const tools=add(p,'div',null,'filters'),sel=add(tools,'select');sel.setAttribute('aria-label','Recorded scenario');const op=add(sel,'option','Choose scenario');op.value='';
 for(const s of run.scenarios){const o=add(sel,'option',s.name);o.value=s.id}sel.value=selection.scenario||'';sel.onchange=()=>navigate(path('testbed',{scenario:sel.value}));link(tools,'Open live clinical controls','testbed',{},'live');
 const s=run.scenarios.find(x=>x.id===selection.scenario);if(s)scenarioCard(s);else scenarioTable(p);
 if(run.evaluation.clinical_receipts){const d=more(p,'Post-scenario clinical service receipts');for(const [k,v] of Object.entries(run.evaluation.clinical_receipts))facts(d,{[k]:v.detail||v.success})}}
function scenarioTable(p){const tb=table(p,['Scenario','Controller','Capture coverage','Detection']);for(const s of run.scenarios)row(tb,[td=>link(td,s.name,'testbed',{scenario:s.id}),s.controller,s.coverage,td=>badge(td,s.outcome)])}
function scenarioCard(s){const p=box(s.name,'Recording '+run.recording+' · '+(s.scope||s.case_folder||run.scope));badge(p,s.outcome);facts(p,{'Controller':s.controller,'Packet corroboration':s.coverage,'Expected rule or behavior':s.expected,'Source':s.sources,'Destination':s.targets,'Profile':run.profile.name,'Packet-clock delay':s.packet_clock_delay_seconds!=null?s.packet_clock_delay_seconds.toFixed(3)+' s':null});
 for(const pr of s.proofs||[]){const d=more(p,pr.label);download(d,pr.evidence);frames(d,pr.frames)}
 const b=bar(p);if(s.alert_id){link(b,'View alert','security',{alert:s.alert_id,scenario:s.id,capture:s.evidence?.replace('.pcap','')});link(b,'Inspect supporting packets','monitor',{alert:s.alert_id,scenario:s.id,capture:s.evidence?.replace('.pcap','')})}if(s.evidence)download(b,s.evidence);
 if(s.id==='pump-to-pacs'){const a=run.alerts.find(a=>a.id===s.alert_id),e=a?.events.find(e=>e.evidence===s.evidence);if(e)assetLinks(b,e,a)}
}
function assetLinks(p,e,a){for(const [ip,ctx] of Object.entries(e.context||{})){const c=ctx.classification;const asset=run.assets.find(x=>x.ip===ip&&x.scope===c?.scope&&x.asset_id===c?.asset_id&&c?.alert_capture_sha256===e.capture_sha256);if(asset)link(p,'Inspect '+asset.name,'assets',{asset:asset.asset_id,scope:asset.scope,capture:e.capture_sha256,alert:a.id,scenario:selection.scenario})}}
function monitor(){const p=box('Packet evidence',run.recording+' · '+run.scope);const selected=selection.capture;
 const alert=selection.alert?selectedAlert():null;
 if(selection.alert&&!alert){note(p,'No matching alert, scope and capture in this recording.');return}
 if(selected){
  const clinicalRows=run.clinical.filter(c=>c.capture_sha256===selected&&(!selection.scope||c.scope===selection.scope)&&(!selection.asset||c.asset_id===selection.asset));
  for(const e of clinicalRows){facts(p,{'Successful clinical exchange':e.protocol,'Workflow':e.workflows,'Source → destination':e.sender+' → '+e.receiver,'Request frames':e.request.frames,'Reply frames':e.reply.frames,'Reply time':utc(e.reply.completed_at)});download(p,e.evidence)}
  const events=alert?.events.filter(e=>e.capture_sha256===selected)||[];
  for(const e of events){facts(p,{'Rule':e.detector,'Observation scope':e.segment,'Decision':e.reason,'Event time':utc(e.time),'Source → target':e.source+' → '+e.target});frames(p,e.frames);if(!e.frames?.length&&e.frame_selector)facts(p,{'Frame selector':e.frame_selector});download(p,e.evidence)}
  const cap=run.captures.find(c=>c.sha256===selected&&(!selection.scope||c.scope===selection.scope));if(!clinicalRows.length&&!events.length){if(cap&&!selection.asset)download(p,cap.evidence);else note(p,'No matching evidence for this run and capture.')}
  justify(p,'Capture identity',selected);if(alert)link(bar(p),'Return to alert','security',{alert:alert.id,capture:selected,scenario:selection.scenario});
 }else clinical(p,run.clinical);
 const health=box('Capture health and flows');facts(health,run.health);if(run.flows.length){const tb=table(health,['Source','Destination','Transport','TCP stream','Observation links']);for(const f of run.flows)row(tb,[f.source_ip+':'+f.source_port,f.destination_ip+':'+f.destination_port,f.transport,f.tcp_stream,f.observation_sources]);note(health,'Latest '+run.flows.length+' retained flow rows.')}else note(health,'A canonical Module 2 flow inventory is unavailable for this study.');
 const d=more(health,'Recording identities and capture health');for(const c of run.captures){const x=more(d,c.scope+' · '+c.sha256.slice(0,12));facts(x,{'Scope':c.scope,'Frames':c.frames,'Health':c.health,'SHA-256':c.sha256});download(x,c.evidence)}
}
function category(p,c){facts(p,{'Device category':c?.category||'unknown','Assessment state':c?.assessment_state||'Unavailable','Reason':c?.reason,'Decision method':c?.method,'Model version':c?.model_version,'Workflow evidence':c?.workflows,'Assessment end':utc(c?.observation_end),'Context relation':c?.context_relation,'Evidence age at event':c?.context_age_seconds!=null?Number(c.context_age_seconds).toFixed(1)+' s':null,'Classification capture':c?.capture_sha256});if(c?.capture_evidence)download(p,c.capture_evidence,'Download clinical classification capture')}
function assets(){const selected=run.assets.find(a=>a.asset_id===selection.asset&&a.scope===selection.scope);if(selection.asset){if(!selected){note(box('Endpoint unavailable'),'The selected asset identity and scope do not match this run.');return}const p=box(selected.name,selected.ip+' · '+selected.scope);facts(p,{'Observed network facts':selected.observed,'Configured registry association':selected.registry.match,'Configured identity':selected.registry.records.map(r=>r.name+' · '+r.role)});category(box('Module 4 assessment','Final inventory snapshot'),selected.classification);
 const a=run.alerts.find(a=>a.id===selection.alert);const e=a?.events.find(e=>e.capture_sha256===selection.capture&&e.context?.[selected.ip]?.classification?.asset_id===selected.asset_id);if(e){category(box('Assessment attached to this alert','Source clinical evidence at event time'),e.context[selected.ip].classification);link(bar(p),'Return to alert','security',{alert:a.id,capture:e.capture_sha256,scenario:selection.scenario})}return}
 const p=box('Endpoint inventory',run.scope);if(!run.assets.length){note(p,'No capture-bound Module 3 registry or Module 4 assessment accompanies this study.');return}const t=table(p,['Endpoint','Registry identity','Observed protocols','Module 4 category','Assessment']);for(const a of run.assets)row(t,[td=>link(td,a.ip,'assets',{asset:a.asset_id,scope:a.scope}),a.name,a.observed.protocols,a.classification.category||'unknown',td=>badge(td,a.classification.assessment_state)])}
function profileLink(p,profile=run.profile){
 link(p,profile.name,'methods',{profile:profile.digest});justify(p,'Profile SHA-256',profile.digest);
}
function selectedAlert(){
 const a=run.alerts.find(a=>a.id===selection.alert);
 if(!a||selection.scope&&selection.scope!==a.scope||selection.capture&&!a.events.some(e=>e.capture_sha256===selection.capture))return null;
 if(selection.scenario&&!run.scenarios.some(s=>s.id===selection.scenario&&s.alert_id===a.id))return null;
 return a;
}
function evidenceNav(p,a,e){
 const args={alert:a.id,capture:e.capture_sha256,scope:a.scope,scenario:selection.scenario};
 link(p,'Inspect supporting packets','monitor',args);
 link(p,'Detector settings','methods',{rule:a.rule,profile:a.profile_digest});
 assetLinks(p,e,a);
}
async function postJSON(url,data){return api(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})}
function review(p,a){
 if(a.status==='resolved'){facts(p,{'Resolution':a.resolution||a.reason});return}
 const form=add(p,'form',null,'filters'),reason=add(form,'input');
 reason.placeholder='Resolution reason';reason.setAttribute('aria-label','Resolution reason');
 const message=add(p,'p','','inline-note');
 function action(title,status){
  const b=button(form,title,async ev=>{ev.preventDefault();if(status==='resolved'&&!reason.value.trim()){message.textContent='Enter the reason for resolving this alert.';reason.focus();return}
   b.disabled=true;try{await postJSON(runQuery('/api/review'),{id:a.id,status,reason:status==='resolved'?reason.value.trim():''});await render()}catch(err){message.textContent=err.message;b.disabled=false}});
  b.type='button';
 }
 if(a.status==='open')action('Acknowledge','acknowledged');action('Resolve','resolved');
}
function security(){
 if(!selection.alert){
  const p=box('Grouped alerts',run.recording+' · '+run.profile.name);const t=table(p,['Behavior','Source → target','First packet time (UTC)','Severity','Review']);
  for(const a of run.alerts)row(t,[td=>link(td,a.label||a.rule,'security',{alert:a.id,scope:a.scope}),a.source+' → '+a.target,utc(a.first),a.severity,td=>badge(td,a.status)]);
  if(!run.alerts.length)note(p,run.captures.some(c=>c.evidence)?'Zero grouped alerts observed.':'Capture unavailable for this recording.');return;
 }
 const a=selectedAlert();if(!a){note(box('Alert association unavailable'),'This recording, scenario, scope and capture do not identify the same alert.');return}
 const events=selection.capture?a.events.filter(e=>e.capture_sha256===selection.capture):a.events;
 const index=Math.min(Math.max(0,Number.parseInt(selection.event||'0',10)||0),events.length-1),e=events[index];
 const p=box(a.label||a.rule,'Module 5 · '+a.scope);badge(p,a.status);
 facts(p,{'Why this alert opened':e.reason,'Endpoints':a.source+' → '+a.target,'First packet evidence':utc(a.first),'Latest packet evidence':utc(a.latest),'Alert severity':a.severity,'Severity basis':e.severity_reason||a.severity_reason,'Rule':a.rule,'Stored profile':a.profile_name});
 const b=bar(p);evidenceNav(b,a,e);link(b,'Return to study','evaluation');
 const m=box('Detector decision',e.reason);
 if(events.length>1){const label=add(m,'label','Detector event '),s=add(label,'select');s.setAttribute('aria-label','Detector event');events.forEach((ev,n)=>{const o=add(s,'option',(n+1)+' · '+utc(ev.time));o.value=n});s.value=index;s.onchange=()=>navigate(path('security',{...selection,event:s.value}));}
 facts(m,{'Decision time':utc(e.time),'Observed segment':e.segment,'VLAN':e.vlan||'Untagged',...e.measurements});
 frames(m,e.frames);if(e.frame_selector)facts(m,{'Frame selection':e.frame_selector});
 if(e.flow_id||e.tcp_stream!=null)facts(m,{'Flow':e.flow_id,'TCP stream':e.tcp_stream});
 else note(m,'This event carries packet references. Its detector record supplies no separate flow ID.');
 download(m,e.evidence);justify(m,'Capture SHA-256',e.capture_sha256);justify(m,'Detector configuration SHA-256',a.profile_digest);
 if(Object.keys(e.context||{}).length){
  const ctx=box('Endpoint context','Registry identity and clinical assessment recorded for this event.');ctx.id='endpoint-context';
  for(const [ip,d] of Object.entries(e.context)){const sub=more(ctx,d.registry_name||ip);facts(sub,{'Endpoint':ip,'Registry identity':d.registry_name,'Registry criticality':d.critical,'Registry source':d.source});category(sub,d.classification)}
 }
 review(box('Alert review'),a);
 if(location.hash==='#endpoint-context'){
  const context=document.getElementById('endpoint-context');
  if(context){for(const d of context.querySelectorAll('details'))d.open=true;requestAnimationFrame(()=>context.scrollIntoView({block:'start'}))}
 }
}
function methodsView(rows,live=null){
 const p=box('Detector profile',live?live.profile+' · '+live.profile_status:run.recording);
 if(!live)for(const profile of run.profiles){const a=link(p,profile.name,'methods',{profile:profile.digest});a.className='study-link';a.setAttribute('aria-current',String(profile.digest===(selection.profile||run.profile.digest)))}
 justify(p,'Selected configuration SHA-256',live?live.profile_digest:selection.profile||run.profile.digest);
 for(const m of rows){const d=more(p,m.name+' · '+m.status);d.id='method-'+m.id;d.open=m.id===selection.rule;badge(d,m.status);
  facts(d,{'Why it matters':m.why,'Scope and assumptions':m.assumptions,'Evidence required':m.evidence,'Decision rule':m.decision,'Variables and configuration':m.parameters,'Threshold source':m.thresholds,'Validation status':m.validation});
  const refs=bar(d);for(const src of m.references){const a=add(refs,'a',src.title,'row-link');a.href=src.url;a.target='_blank';a.rel='noopener noreferrer'}
 }
}
function evaluation(){
 const studiesBox=box('Evaluation studies');studies(studiesBox);
 const p=box(run.title,run.recording+' · '+run.mode);profileLink(p);
 if(selection.run==='external'){
  const recs=run.evaluation.recordings,benign=recs.find(r=>r.reviewed_capture_hours!=null);
  if(benign){cards([['Original false alerts',benign.original_false_alerts,benign.original_false_alerts_per_hour.toFixed(2)+' per reviewed hour'],['Revised false alerts',benign.revised_false_alerts,benign.revised_false_alerts_per_hour.toFixed(2)+' per reviewed hour'],['Reviewed benign exposure',benign.reviewed_capture_hours.toFixed(3)+' h',benign.usable_seconds.toLocaleString()+' complete seconds']])}
  const c=box('Retrospective UDP comparison','Three previously inspected external recordings. Expected attack behavior comes from file labels. Independent onset times are unavailable.');
  const tb=table(c,['Recording / usable seconds','Original grouped alerts','Revised grouped alerts','Expected and observed','Evidence']);
  for(const r of recs){row(tb,[r.file+' · '+r.usable_seconds.toLocaleString()+' s',r.original_grouped,r.revised_grouped,r.original_false_alerts!=null?'Benign · '+r.revised_false_alerts+' revised false alert':r.expected_rule+' · '+(r.expected_behavior_detected?'Detected':'Missed')+' · '+r.expected_target,td=>{const cap=run.captures.find(c=>c.sha256===r.capture_sha256);download(td,cap?.evidence);const a=run.alerts.find(a=>a.scope===r.file);if(a)link(td,'Inspect revised alert','security',{scope:a.scope,alert:a.id,capture:r.capture_sha256})}])}
  for(const profile of run.profiles)profileLink(c,profile);
 }else if(selection.run==='udp'){
  const timed=run.scenarios.map(s=>s.packet_clock_delay_seconds).filter(Number.isFinite);
  if(timed.length)note(p,'Packet-clock delay across detected 300 and 600 PPS cases: '+Math.min(...timed).toFixed(2)+'–'+Math.max(...timed).toFixed(2)+' seconds.');
  const c=box('UDP rates and packet evidence','Each row is a separate GNS3 recording. The 25 and 100 PPS cases missed the expected detector.');
  const t=table(c,['Case / PPS per sender','Expected behavior','Outcome','Packet-clock delay','Evidence']);
  for(const s of run.scenarios)row(t,[s.name,s.expected,td=>badge(td,s.outcome),s.packet_clock_delay_seconds==null?'—':s.packet_clock_delay_seconds.toFixed(3)+' s',td=>{const b=bar(td);if(s.alert_id){const args={scope:s.case_folder,alert:s.alert_id,capture:s.capture_sha256,scenario:s.id};link(b,'View alert','security',args);link(b,'Inspect supporting packets','monitor',args)}download(b,s.evidence)}]);
 }else{
  const ev=run.evaluation;if(selection.run==='hospital')note(p,'The original 25 PPS hospital cases used '+run.profile.name+'. The revised UDP profile missed those rates in the separate rate study.');
  scenarioTable(p);
  const c=box('Normal traffic and clinical receipts');facts(c,{'Pre-scenario grouped alerts (snapshot)':ev.normal_alerts,'Separate reviewed benign recording':ev.independent_benign?.source,'Reviewed benign exposure (seconds)':ev.independent_benign?.seconds,'Grouped false alerts on that separate recording':ev.independent_benign?.false_alerts});
  clinical(c,run.clinical);if(ev.clinical_receipts){const d=more(c,'Clinical service checks');for(const [name,v] of Object.entries(ev.clinical_receipts))facts(d,{[name]:v.detail||v.success})}
 }
 if(run.evaluation.limitations)note(p,safeText(run.evaluation.limitations));sources();
}
function livePage(){if(selection.page==='overview')moduleDirectory();
 const l=activeLive;if(!l){note(box('Live services unavailable'),'The console could not reach the live status service. Select a saved run above to inspect its evidence.');return}
 const moduleId=modulePages[selection.page]; if(moduleId&&moduleId!==1){nativeView(moduleId);const svc=l.services.find(s=>s.module===moduleId);note(root,svc?.state==='Unavailable'?'The live service is offline. Select a saved recording above to inspect its evidence.':('Service status · '+(svc?.state||'Unavailable')));if(names[l.session])link(root,'Inspect latest recorded evidence',selection.page,{},l.session);return} const p=box('Hospital clinical session',l.project_name+' · '+l.scenario.controller+' · Module 2 capture '+l.capture_state);const sessionInfo=more(p,'Session identity and detector profile');facts(sessionInfo,{'Project ID':l.project_id,'Live capture':l.capture_state,'Latest clinical session':l.session,'Scope':l.scope,'Detector profile':l.profile,'Profile status':l.profile_status,'Controller receipt':l.scenario.controller,'Detector outcome in latest session':l.scenario.outcome});
 if(l.profile_digest)justify(sessionInfo,'Profile configuration SHA-256',l.profile_digest);
 if(names[l.session]){
  const links=bar(p);link(links,'Inspect normal clinical exchanges','monitor',{},l.session);
  link(links,l.finished?'Inspect this completed clinical recording':'Inspect current normal snapshot',selection.page,{},l.session);
  if(l.accepted_proofs&&l.indexed&&!l.scenarios)link(links,'Open pump-to-PACS evidence','testbed',{scenario:'pump-to-pacs'},l.session);
 }
 if(selection.page==='evaluation'){studies(p);return}
 if(selection.page==='testbed'||selection.page==='overview'){
  const form=bar(p),status=add(p,'p',l.reason,'inline-note');
  for(const [action,label,enabled] of [['normal','Start normal clinical traffic',l.normal_enabled],['stop','End practice session',l.stop_enabled]]){
   const btn=button(form,label,async()=>{btn.disabled=true;try{const r=await postJSON('/api/action?run=live',{action,request_id:crypto.randomUUID()});status.textContent=r.detail;await render()}catch(err){status.textContent=err.message}});btn.disabled=!enabled;
  }
  link(form,'Inspect the six recorded scenarios','testbed',{},'hospital');
 }
 if(moduleId===1){liveScenarioCards(l);nativeView(1)}
 if(Object.keys(l.receipts||{}).length){const c=box('Clinical service receipts');facts(c,Object.fromEntries(Object.entries(l.receipts).map(([k,v])=>[k,v?'Successful':'Failed'])))}
 readiness(box('Live service readiness'),l);
}
const modulePages={testbed:1,monitor:2,assets:3,classification:4,security:5};
function liveScenarioCards(l){
 const p=box('Run one scenario',l.stop_enabled?'Finish and inspect one case before starting the next.':'Start normal clinical traffic to enable these controls. Results below belong to the last saved session.');
 add(p,'p',(l.stop_enabled?'Practice session: ':'Last saved session: ')+(l.session||'None'),'inline-note');
 add(p,'p','Detector profile: '+l.profile+' · '+l.profile_status,'inline-note');
 note(p,'These controls use the original Module 1 bounded scenarios (UDP: 25 PPS per sender). The revised UDP rate study is separate; its profile missed 25 and 100 PPS.');
 const grid=add(p,'div',null,'scenario-grid');
 for(const s of l.scenarios||[]){
  const card=add(grid,'article',null,'scenario-card');card.dataset.scenario=s.id;
  add(card,'h3',s.title);add(card,'p','Expected: '+s.expected,'muted');
  facts(card,{'Progress':s.progress,'Controller':s.controller,'Capture coverage':s.coverage,'Detector outcome':s.outcome});
  const actions=bar(card),message=add(card,'p',s.error||'','inline-note');message.setAttribute('role','status');
  const runButton=button(actions,'Run',async()=>{
   for(const b of document.querySelectorAll('.scenario-card button'))b.disabled=true;
   try{const result=await postJSON('/api/action?run=live',{action:s.id,request_id:crypto.randomUUID()});message.textContent=result.detail}
   catch(err){message.textContent=err.message}
   liveChecked=0;clearTimeout(clockTimer);await tickLive(serial);
  });runButton.disabled=!s.enabled;runButton.setAttribute('aria-label','Run '+s.title);
  if(s.alert_id&&s.capture_sha256&&names[l.session]){
   const args={scenario:s.recorded_scenario_id,alert:s.alert_id,capture:s.capture_sha256};
   link(actions,'View alert','security',args,l.session);
   link(actions,'Inspect packets','monitor',args,l.session);
   const contextLink=link(actions,'Open endpoint context','security',args,l.session);contextLink.href+='#endpoint-context';
  }
 }
}

const moduleDescriptions=['','Clinical workload, packet activity and service receipts','Capture health, connections and protocol evidence','Inventory, protocol participation and communications','Clinical category decisions and model evaluation','Alert timeline, detector coverage and packet evidence'];
function nativeView(id){
 const panel=add(root,'section',null,'module-content');panel.dataset.native=id;
 const frame=add(panel,'iframe');frame.title='Module '+id+' telemetry';frame.className='module-frame';
 const query=new URLSearchParams(id===4?{view:'classification'}:{});if(selection.endpoint)query.set('endpoint',selection.endpoint);
 frame.src='/module/'+id+'/'+(query.size?'?'+query:'');
}
window.addEventListener('message',event=>{
 if(event.origin!==location.origin||event.data?.type!=='hiot-module-size')return;
 const frame=Array.from(document.querySelectorAll('.module-frame')).find(f=>f.contentWindow===event.source);
 if(frame&&Number.isFinite(event.data.height))frame.style.height=Math.max(250,Math.min(event.data.height+8,80000))+'px';
});
function distribution(p,items){
 const entries=Object.entries(items).sort((a,b)=>b[1]-a[1]);if(!entries.length){note(p,'No observations for this recording.');return}
 const max=Math.max(...entries.map(x=>x[1]),1);
 for(const [label,count] of entries){const r=add(p,'div',null,'distribution');add(r,'span',label);const m=add(r,'meter');m.min=0;m.max=max;m.value=count;m.setAttribute('aria-label',label);add(r,'strong',count)}
}
function classificationView(){
 const p=box('Clinical category decisions',run.scope);const t=table(p,['Endpoint','Module 4 category','Assessment','Decision reason']);
 for(const a of run.assets)row(t,[td=>link(td,a.name,'assets',{asset:a.asset_id,scope:a.scope}),a.classification.category||'unknown',a.classification.assessment_state,a.classification.reason]);if(!run.assets.length)note(p,'No scoped classification observations accompany this study.');
}
function recordedChart(page){
 const titles={testbed:'Scenario outcomes',monitor:'Transport in displayed flows',assets:'Registry association',classification:'Observed medical-device categories',security:'Alerts by detector'};
 const counts={};let values=[];
 if(page==='testbed')values=run.scenarios.map(s=>s.outcome);
 if(page==='monitor')values=run.flows.map(f=>f.transport);
 if(page==='assets')values=run.assets.map(a=>a.registry.match);
 if(page==='classification')values=run.assets.map(a=>a.classification.category||'unknown');
 if(page==='security')values=run.alerts.map(a=>a.label||a.rule);
 for(const v of values)counts[v]=(counts[v]||0)+1;
 const p=box(titles[page],run.title+' · '+run.mode);distribution(p,counts);link(p,'Open live module dashboard',page,{},'live');
}
// Reconcile the live status area without touching the running chart, focus or open details.
function syncNode(old,next){
 if(!old){return}
 if(old.nodeType!==next.nodeType||old.nodeName!==next.nodeName){old.replaceWith(next);return}
 if(old.nodeType===3){if(old.data!==next.data)old.data=next.data;return}
 if(old.dataset.native&&old.dataset.native===next.dataset.native)return;
 for(const attr of Array.from(old.attributes))if(attr.name!=='open'&&!next.hasAttribute(attr.name))old.removeAttribute(attr.name);
 for(const attr of next.attributes)if(old.getAttribute(attr.name)!==attr.value)old.setAttribute(attr.name,attr.value);
 if(next.onclick&&old.tagName!=='BUTTON')old.onclick=next.onclick;
 const a=Array.from(old.childNodes),b=Array.from(next.childNodes);
 for(let i=0;i<b.length;i++){if(i<a.length)syncNode(a[i],b[i]);else old.append(b[i])}for(let i=b.length;i<a.length;i++)a[i].remove();
}
async function tickLive(ticket){
 if(ticket!==serial)return;
 try{
  const [l,list]=await Promise.all([probe(),api('/api/runs')]);if(ticket!==serial)return;
  for(const [id,title] of Object.entries(list))if(!names[id]){names[id]=title;add($('run'),'option',title).value=id}
  activeLive=l;const content=root,draft=document.createElement('div');draft.id='content';draft.setAttribute('aria-live','off');
  try{root=draft;livePage()}finally{root=content}
  syncNode(content,draft);
 }finally{if(ticket===serial)clockTimer=setTimeout(()=>tickLive(ticket),8000)}
}
function navigate(url){history.pushState(null,'',url);window.scrollTo(0,0);render()}
function drawNav(){const nav=$('nav');nav.replaceChildren();Object.entries(pages).forEach(([id,title],i)=>{const a=link(nav,'',id);a.className='nav-button';if(selection.page===id)a.setAttribute('aria-current','page');
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg'),g=document.createElementNS(svg.namespaceURI,'path');svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('aria-hidden','true');g.setAttribute('d',glyphs[id==='classification'?4:i>(Object.keys(pages).indexOf('classification'))?i-1:i]);svg.append(g);a.append(svg);add(a,'span',title);add(a,'span',mods[i],'nav-index')})}
let liveCache=null,liveChecked=0;
async function probe(){if(Date.now()-liveChecked<4000)return liveCache;try{liveCache=await api('/api/live')}catch{liveCache=null}liveChecked=Date.now();return liveCache}
async function render(){
 const ticket=++serial;clearTimeout(clockTimer);selection=Object.fromEntries(new URLSearchParams(location.search));
 selection.run=selection.run||'hospital';selection.page=Object.hasOwn(pages,selection.page)?selection.page:'overview';
 const key=selection.run,page=selection.page;
 $('run').value=key;drawNav();$('heading').textContent=pages[page];$('crumb').textContent=pages[page];$('mode').textContent=key==='live'?'Live hospital testbed':'Selected evidence';
 $('sub').textContent=names[key]||key;root.textContent='Loading selected evidence…';
 try{
  if(page==='topology'){const t=await api('/api/topology');if(ticket!==serial)return;root.replaceChildren();topo(t);return}
  if(key==='live'){const [l,list,methodRows]=await Promise.all([probe(),api('/api/runs'),page==='methods'?api('/api/methods?run=live'):null]);if(ticket!==serial)return;
   for(const [id,title] of Object.entries(list))if(!names[id]){names[id]=title;add($('run'),'option',title).value=id}
   activeLive=l;root.replaceChildren();if(methodRows&&l){methodsView(methodRows,l);return}livePage();clockTimer=setTimeout(()=>tickLive(ticket),8000);return}
  const data=await api(runQuery('/api/run'));if(ticket!==serial)return;run=data;
  const methods=page==='methods'?await api(runQuery('/api/methods',selection.profile?{profile:selection.profile}:{})):null;
  const l=page==='overview'?await probe():null;if(ticket!==serial)return;activeLive=l;root.replaceChildren();$('mode').textContent=run.mode;$('sub').textContent=run.title+' · '+run.profile.name;
  if(modulePages[page]&&!selection.alert&&!selection.asset&&!selection.capture&&!selection.scenario)recordedChart(page); ({overview,testbed,monitor,assets,classification:classificationView,security,methods:()=>methodsView(methods),evaluation})[page]();
 }catch(err){if(ticket!==serial)return;root.replaceChildren();const p=box('Evidence unavailable');note(p,err.message);if(page==='evaluation')studies(p);link(p,'Inspect topology','topology')}
}
document.addEventListener('click',ev=>{const a=ev.target.closest('a');if(!a||a.origin!==location.origin||a.pathname!=='/'||!a.search||ev.ctrlKey||ev.metaKey||ev.shiftKey||ev.altKey)return;ev.preventDefault();navigate(a.href)});
window.addEventListener('popstate',render);
$('refresh').onclick=()=>{liveChecked=0;render()};
$('run').onchange=ev=>navigate(path(selection.page,{},ev.target.value));
api('/api/runs').then(data=>{names=data;for(const [id,name] of Object.entries(data)){const opt=add($('run'),'option',name);opt.value=id}return render()}).catch(err=>{root.textContent=err.message});
