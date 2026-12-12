/* Interactive rehearsal of the two clinical controls on the local presenter console. */
'use strict';
const {chromium}=require('../Module 3/tools/node_modules/playwright');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises'),path=require('node:path');
const base='http://127.0.0.1:8935',out=path.resolve(__dirname,'../runs/integrated-panel');
async function run(){
 const browser=await chromium.launch({channel:'chrome',headless:true});
 try{
  const page=await browser.newPage({viewport:{width:1440,height:960}});
  const get=async url=>{const res=await page.request.get(base+url);assert.equal(res.status(),200);return res.json()};
  const t=await get('/api/topology');assert.equal(t.project_state,'closed','Dedicated hospital project must be reachable and idle');
  const control='/?run=live&page=testbed';await page.goto(base+control);
  async function act(label){
   const response=page.waitForResponse(r=>r.url().includes('/api/action')&&r.request().method()==='POST');
   await page.getByRole('button',{name:label,exact:true}).click({timeout:350000});
   const data=await (await response).json();assert.ok(data.accepted,data.detail);return data;
  }
  const opened=await act('Start normal clinical traffic');console.log('Clinical session',opened.session);
  const normalLink=page.getByRole('link',{name:'Inspect normal clinical exchanges',exact:true});
  await page.locator('a[href*="'+opened.session+'"]').first().waitFor({timeout:400000});
  await normalLink.click();await page.getByText('HL7/MLLP · AA acknowledgement',{exact:true}).first().waitFor();
  await page.getByText('DICOM · C-STORE success',{exact:true}).first().waitFor();
  const normal=await get('/api/run?run='+opened.session);assert.equal(normal.evaluation.normal_alerts,0);
  await page.goto(base+control);await act('Run Pump-to-PACS communication');console.log('Pump scenario accepted');
  const route=page.getByRole('link',{name:'Open pump-to-PACS evidence',exact:true});
  await route.waitFor({timeout:250000});await route.click();await page.getByRole('link',{name:'View alert',exact:true}).click();
  await page.getByRole('heading',{name:'Detector decision',exact:true}).waitFor();
  const result=await get('/api/run?run='+opened.session),scenario=result.scenarios[0];
  assert.equal(scenario.id,'pump-to-pacs');assert.equal(scenario.outcome,'Detected');
  const alert=result.alerts.find(a=>a.id===scenario.alert_id),event=alert.events.find(e=>e.evidence===scenario.evidence);
  const checks=Object.values(result.evaluation.clinical_receipts);assert.ok(checks.length&&checks.every(x=>x.success));
  const record={recording:opened.session,scope:result.scope,profile:result.profile.name,config_sha256:result.profile.digest,
   pre_scenario_alerts:normal.evaluation.normal_alerts,clinical:normal.clinical,controller:scenario.controller,
   packet_proofs:scenario.proofs,matching_rule:alert.rule,source:event.source,target:event.target,measurements:event.measurements,
   packet_frames:event.frames,alert_capture:event.capture_sha256,pump_category:event.context[event.source]?.classification?.category,
   classification_age:event.context[event.source]?.classification?.context_age_seconds,successful_receipts:checks.length};
  await fs.writeFile(path.join(out,'clinical-walkthrough.json'),JSON.stringify(record,null,2));
  console.log('Verified packet-backed clinical workflow and',checks.length,'clinical receipts');
 }finally{await browser.close()}
}
run().catch(err=>{console.error(err);process.exitCode=1});
