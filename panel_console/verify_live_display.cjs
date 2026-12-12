const {chromium}=require('../Module 3/tools/node_modules/playwright'),assert=require('node:assert/strict'),fs=require('node:fs/promises');
(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true}),report=[];
 try{
  for(const [id,view] of [[1,'testbed'],[2,'monitor'],[3,'assets'],[4,'classification'],[5,'security']]){
   const page=await browser.newPage({viewport:{width:1440,height:960}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
   await page.goto('http://127.0.0.1:8935/?run=live&page='+view);
   await page.frameLocator('.module-frame').locator('#module-document').waitFor();
   const frame=page.frames().find(f=>f.url().includes('/module/'));
   await frame.waitForFunction(()=>document.body.dataset.inputState==='connected',{},{timeout:45000});
   if(id===1){await frame.waitForFunction(()=>Number(document.getElementById('frames').textContent.replaceAll(',',''))>0);
    const frames=await frame.locator('#frames').innerText();report.push({module:id,frames});await frame.evaluate(()=>window.documentToken='retained');const height=await page.locator('.module-frame').evaluate(e=>e.offsetHeight);await page.waitForTimeout(18000);assert.equal(await frame.evaluate(()=>window.documentToken),'retained');assert.ok(await page.locator('.module-frame').evaluate(e=>e.offsetHeight)>0);assert.equal(await frame.locator('.shell>.session:visible').count(),0);
   }
   if(id===3)await frame.waitForFunction(()=>Number(document.getElementById('resultCount').textContent.replaceAll(',',''))>0);
   if(id===4){const panel=frame.locator('.panel').filter({hasText:'Live clinical assessments'});await panel.locator('tbody tr').first().waitFor({timeout:45000});assert.ok(await panel.locator('tbody tr').count()>0);report.push({module:id,rows:await panel.locator('tbody tr').count()})}
   assert.deepEqual(errors,[]);await page.screenshot({path:'runs/integrated-panel/browser/module-'+id+'-live-data.png'});console.log('PASS Live Module '+id);await page.close();
  }
 }finally{await fs.writeFile('runs/integrated-panel/browser/live-display-checks.json',JSON.stringify(report,null,2));await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
