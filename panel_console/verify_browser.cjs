/* Browser acceptance against a loopback-only console. Writes figures and the report under runs/. */
'use strict';
const {chromium}=require('../Module 3/tools/node_modules/playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises'), os=require('node:os'), path=require('node:path');
const {spawn}=require('node:child_process'),{createHash}=require('node:crypto');
const repo=path.resolve(__dirname,'..'),out=path.join(repo,'runs','integrated-panel','browser');
const checks=[],errors=[];
async function check(name,work){await work();checks.push(name);console.log('PASS',name)}
async function run(){
 await fs.mkdir(out,{recursive:true});
 const temp=await fs.mkdtemp(path.join(os.tmpdir(),'hiot-console-'));
 const server=spawn(path.join(repo,'.venv','Scripts','python.exe'),['-m','panel_console','--port','0','--reviews',path.join(temp,'review.sqlite')],{cwd:repo,windowsHide:true});
 let browser;
 try{
  const base=await new Promise((resolve,reject)=>{server.once('error',reject);server.once('exit',code=>reject(Error('Server exit '+code)));server.stdout.on('data',b=>{const m=String(b).match(/http:\/\/127\.0\.0\.1:\d+/);if(m)resolve(m[0])})});
  browser=await chromium.launch({channel:'chrome',headless:true});const page=await browser.newPage({viewport:{width:1440,height:960},acceptDownloads:true});page.on('pageerror',err=>errors.push(err.message));
  const get=async url=>{const r=await page.request.get(base+url);assert.equal(r.status(),200,url);return r.json()};
  const names=await get('/api/runs'),hospital=await get('/api/run?run=hospital'),udp=await get('/api/run?run=udp'),external=await get('/api/run?run=external');
  const text=()=>page.locator('#content').innerText(),go=async(run,pageName,extra={})=>{await page.goto(base+'/?'+new URLSearchParams({run,page:pageName,...extra}));await ready()};
  async function ready(){await page.locator('#content .box').first().waitFor();assert.equal(await page.getByRole('heading',{name:'Evidence unavailable',exact:true}).count(),0,await text())}
  async function follow(locator){await locator.click();await ready()}
  await check('All eight hospital pages render in the reference theme',async()=>{
   for(const name of ['overview','topology','testbed','monitor','assets','security','methods','evaluation']){
    await go('hospital',name);assert.equal(await page.locator('#nav [aria-current=page]').count(),1);assert.equal(await page.locator('#run').inputValue(),'hospital');
    if(name==='topology'){for(const name of ['Staff','Medical','Services'])await page.getByRole('heading',{name,exact:true}).waitFor()}
    if(name==='overview')await page.screenshot({path:path.join(out,'desktop-overview.png')});
   }
  });
  await check('HL7 and DICOM open paired request/reply evidence with verified downloads',async()=>{
   for(const c of hospital.clinical){await go('hospital','overview');const tr=page.locator('tr').filter({hasText:c.protocol});await follow(tr.getByText('Inspect exchange').first());
    assert.ok((await text()).includes(c.sender));assert.ok((await text()).includes('Reply frames'));const result=await page.request.get(base+'/api/evidence?'+new URLSearchParams({run:'hospital',id:c.evidence}));assert.equal(createHash('sha256').update(await result.body()).digest('hex'),c.capture_sha256)
   }
  });
  await check('Hospital six-scenario outcomes and pump-to-PACS evidence chain',async()=>{
   assert.equal(hospital.scenarios.length,6);assert.ok(hospital.scenarios.every(s=>s.outcome==='Detected'&&s.proofs.some(f=>f.module==='module1'&&f.evidence)&&s.proofs.some(f=>f.module==='module2'&&f.evidence)));
   await go('hospital','testbed');await page.getByLabel('Recorded scenario').selectOption('pump-to-pacs');await ready();await follow(page.getByRole('link',{name:'View alert',exact:true}));
   const a=hospital.alerts.find(a=>a.rule==='policy');assert.ok((await text()).includes('11112'));assert.ok((await text()).includes('2575'));
   const sourceAsset=hospital.assets.find(x=>x.ip===a.source);
   await follow(page.locator('a[href*="page=assets"]').filter({hasText:sourceAsset.name}).first());assert.ok((await text()).includes('infusion_pump'));assert.ok((await text()).includes('Evidence age at event'));
   await page.goBack();await ready();await follow(page.getByRole('link',{name:'Detector settings'}));assert.ok((await text()).includes('10.77.30.40'));
  });
  await check('Both 300 PPS cases open their own alerts and captures and return to UDP study',async()=>{
   for(const s of udp.scenarios.filter(c=>c.pps_per_source===300)){
    await go('udp','evaluation');const tr=page.locator('tr').filter({hasText:s.name});
    assert.ok((await tr.innerText()).includes(s.packet_clock_delay_seconds.toFixed(3)));
    await follow(tr.getByText('View alert'));await follow(page.getByRole('link',{name:'Inspect supporting packets'}));
    await page.getByText('Capture identity',{exact:true}).click();
    assert.ok((await text()).includes(s.capture_sha256));
    const dl=page.waitForEvent('download');await page.getByRole('link',{name:'Download original capture',exact:true}).first().click();
    const bytes=await fs.readFile(await (await dl).path());assert.equal(createHash('sha256').update(bytes).digest('hex'),s.capture_sha256);
    await page.goBack();await ready();await page.goBack();await ready();assert.equal(await page.locator('#run').inputValue(),'udp')
   }
   assert.ok(udp.scenarios.filter(s=>[25,100].includes(s.pps_per_source)).every(s=>!s.alert_id));await page.screenshot({path:path.join(out,'udp-evaluation.png')})
  });
  await check('External counts, reviewed exposure and per-profile enablement',async()=>{
   await go('external','evaluation');const content=await text();for(const n of ['14,205','34','8.62','0.25','3.946'])assert.ok(content.includes(n),n);
   for(const p of external.profiles){const methods=await get('/api/methods?run=external&profile='+p.digest);assert.equal(methods.filter(m=>m.enabled).length,2);assert.ok(methods.every(m=>m.config_sha256===p.digest))}
   await page.screenshot({path:path.join(out,'external-comparison.png')})
  });
  await check('The same pump IP has separate recorded identities; mixed capture and alert links fail closed',async()=>{
   const key=Object.keys(names).find(k=>k.startsWith('clinical-'));assert.ok(key);const clinical=await get('/api/run?run='+key);
   const pump=clinical.assets.find(a=>a.ip==='10.77.20.20'),old=hospital.assets.find(a=>a.ip===pump.ip);assert.notEqual(old.asset_id,pump.asset_id);assert.notEqual(old.scope,pump.scope);
   await go(key,'assets',{asset:old.asset_id,scope:old.scope});assert.ok((await text()).includes('do not match'));
   await go(key,'testbed',{scenario:'pump-to-pacs'});await follow(page.getByRole('link',{name:'View alert',exact:true}));assert.ok((await text()).includes('11112'));await page.screenshot({path:path.join(out,'fresh-policy-alert.png')});
   const [a,b]=udp.scenarios.filter(s=>s.pps_per_source===300);await go('udp','security',{alert:a.alert_id,scope:a.case_folder,capture:b.capture_sha256});assert.ok((await text()).includes('association unavailable'));
   await go('udp','monitor',{alert:a.alert_id,capture:b.capture_sha256});assert.ok((await text()).includes('No matching alert'));assert.equal(await page.locator('#content a[download]').count(),0);
   assert.equal((await page.request.get(base+'/api/evidence?run=hospital&id='+b.evidence)).status(),404);
  });
  await check('Acknowledgement and resolution persist for the selected recording only',async()=>{
   const a=hospital.alerts.find(a=>a.status==='open');await go('hospital','security',{alert:a.id});await page.getByRole('button',{name:'Acknowledge'}).click();await page.locator('.state',{hasText:'acknowledged'}).waitFor();
   await page.getByLabel('Resolution reason').fill('Acceptance test in isolated review store');await page.getByRole('button',{name:'Resolve',exact:true}).click();await page.locator('.state',{hasText:'resolved'}).waitFor();await page.reload();await ready();assert.ok((await text()).includes('Acceptance test in isolated review store'));
  });
  await check('Saved evidence stays navigable with the live backend unavailable',async()=>{
   await page.route('**/api/live',route=>route.fulfill({status:503,contentType:'application/json',body:'{"error":"Unavailable"}'}));await go('hospital','overview');assert.ok((await text()).includes('Live service status unavailable'));await go('live','testbed');assert.ok((await text()).includes('Live services unavailable'));await go('udp','evaluation');assert.ok((await text()).includes('3.625'));
  });
  await check('Small screen navigation, evidence and tables stay within the viewport',async()=>{
   await page.setViewportSize({width:390,height:844});for(const tab of ['evaluation','security','testbed','topology']){await go('udp',tab);assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),tab)}
   await go('udp','evaluation');await page.screenshot({path:path.join(out,'mobile-evaluation.png')});
  });
  assert.deepEqual(errors,[]);
 }finally{await browser?.close();server.kill();await fs.writeFile(path.join(out,'acceptance.json'),JSON.stringify({checks,errors},null,2))}
}
run().catch(e=>{console.error(e);process.exitCode=1});
