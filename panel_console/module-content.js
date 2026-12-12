/* Use one application shell while retaining each module's existing view logic. */
(()=>{
 const number=location.pathname.split('/')[2];
 document.body.dataset.module=number;
 const tabs=document.createElement('nav');tabs.className='native-tabs';tabs.setAttribute('aria-label','Module views');
 if(number==='3'||number==='4'){
  document.querySelectorAll('.sidebar [data-view]').forEach(button=>tabs.append(button));
 }else if(number==='5'){
  const original=document.querySelector('aside nav');if(original)while(original.firstChild)tabs.append(original.firstChild);
 }
 const host=document.querySelector('main');if(host&&tabs.children.length)host.before(tabs);
 if(number==='1'){
  const details=document.querySelector('.session>details');
  if(details&&host){details.classList.add('module-session');details.open=false;host.prepend(details)}
 }
 const connection=document.createElement('div');connection.className='module-connection';
 connection.textContent='Waiting for Module '+number+' observations…';
 document.body.dataset.inputState='waiting';
 if(host)host.before(connection);
 const fetchOriginal=window.fetch;
 window.fetch=async(...args)=>{
  const url=String(args[0]);const observation=url.includes('/api/status')||url.includes('/api/assets?')||url.includes('/api/summary');
  try{
   const response=await fetchOriginal(...args);
   if(observation){
    connection.hidden=response.ok;
    document.body.dataset.inputState=response.ok?'connected':'unavailable';
    connection.textContent='Module '+number+' service unavailable. Start normal traffic from Hospital testbed, or select a saved recording to inspect its evidence.';
   }
   return response;
  }catch(error){
   if(observation){connection.hidden=false;document.body.dataset.inputState='unavailable';connection.textContent='Module '+number+' connection interrupted. Waiting for the service to respond.'}
   throw error;
  }
 };
 const observationPath=number==='5'?'summary':'status';
 fetch('/module/'+number+'/api/'+observationPath).catch(()=>{});
 if(number==='4')tabs.querySelector('[data-view="classification"]')?.click();
 if(number==='3'||number==='4'){
  const section=document.querySelector('#classification'),panel=document.createElement('section');
  const evaluationTitle=document.querySelector('#reviewSource')?.parentElement.querySelector('h2');
  if(evaluationTitle)evaluationTitle.textContent='Labeled evaluation results';
  const summary=document.querySelector('#reviewSummary');
  function labelMissingReport(){
   if(summary?.textContent==='No labeled evaluation recording loaded for this dataset.')
    summary.textContent='No labeled evaluation report is loaded for this selection. Live clinical assessments are shown above.';
  }
  if(summary)new MutationObserver(labelMissingReport).observe(summary,{childList:true,characterData:true,subtree:true});
  labelMissingReport();
  panel.className='panel';panel.style.marginBottom='20px';
  const heading=document.createElement('div');heading.className='panel-header';
  const title=document.createElement('h2');title.textContent='Live clinical assessments';heading.append(title);panel.append(heading);
  const content=document.createElement('div');content.className='panel-body';panel.append(content);section?.prepend(panel);
  content.textContent='Loading live clinical assessments…';
  let loading=false;
  async function assessments(){
   if(loading)return;loading=true;
   try{
    const response=await fetch('/module/'+number+'/api/assets?registered=1&limit=200');if(!response.ok)throw Error('Clinical assessment service is unavailable.');
    const inventory=await response.json(),rows=[];
    for(let offset=0;offset<inventory.records.length;offset+=4){
     const batch=await Promise.all(inventory.records.slice(offset,offset+4).map(async asset=>{
      const r=await fetch('/module/'+number+'/api/assets/'+encodeURIComponent(asset.asset_id));
      if(!r.ok)return {asset,error:'Assessment unavailable'};
      return {asset,value:(await r.json()).classification};
     }));rows.push(...batch);
    }
    const P=Presentation;
    P.preserve(content,()=>{
     content.replaceChildren();const assets=rows.map(r=>({...r.asset,classification:r.value||{}}));P.summary(content,assets);
     for(const group of ['Medical candidates','Workstations and services','Other observed addresses']){
      const members=rows.filter(r=>P.group(r.asset)===group);if(!members.length)continue;
      P.el(content,'h3',group);
      for(const {asset,value,error} of members){
       const c=value||{},d=P.el(content,'details');d.dataset.key=asset.asset_id;
       const name=asset.configured.records.map(r=>r.name).join(', ')||asset.ip;
       P.el(d,'summary',name+' · '+(c.category||'unknown')+' · '+P.reason(c));
       const dl=P.el(d,'dl',null,'facts');
       for(const [label,text] of Object.entries({'Endpoint':asset.ip,'Configured identity':name,'Observed protocols':asset.protocols?.join(', '),'Assessment state':c.state||c.assessment_state,'Decision method':c.method,'Evidence ended':c.observation_end?new Date(c.observation_end*1000).toISOString():'Not recorded','Evidence age at event (seconds)':c.context_age_seconds})){P.el(dl,'dt',label);P.el(dl,'dd',text??'Not recorded')}
       const evidence=P.el(d,'details');evidence.dataset.key=asset.asset_id+'-evidence';P.el(evidence,'summary','Technical reason and packet evidence');P.el(evidence,'p',error||c.reason||'Unavailable');P.el(evidence,'code',c.capture_sha256||'Capture unavailable');
       for(const e of c.evidence||[])P.el(evidence,'p',(e.protocol||'Clinical exchange')+' · frames '+(e.frames||[]).join(', '));
      }
     }
    });
    if(!rows.length)content.textContent='No registered endpoints observed in this live service.';
   }catch(error){content.textContent=error.message}finally{loading=false}
  }
  assessments();setInterval(assessments,15000);
 }
 const documentContent=document.createElement('div');documentContent.id='module-document';
 while(document.body.firstChild)documentContent.append(document.body.firstChild);
 document.body.append(documentContent);
 let lastHeight=0,scheduled=false;
 function size(){scheduled=false;const height=Math.ceil(documentContent.getBoundingClientRect().height);
  if(Math.abs(height-lastHeight)>2){lastHeight=height;parent.postMessage({type:'hiot-module-size',module:number,height},location.origin)}
 }
 function schedule(){if(!scheduled){scheduled=true;requestAnimationFrame(size)}}
 new MutationObserver(schedule).observe(document.body,{childList:true,subtree:true,attributes:true});
 new ResizeObserver(schedule).observe(documentContent);
 window.addEventListener('resize',schedule);window.addEventListener('load',schedule);schedule();
})();
