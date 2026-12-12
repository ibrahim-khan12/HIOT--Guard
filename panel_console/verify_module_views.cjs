const {chromium}=require('../Module 3/tools/node_modules/playwright');
const assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true});
 try{
  for(const [id,view,selector] of [[1,'testbed','#traffic'],[2,'monitor','#start'],[3,'assets','#inventory'],[4,'classification','#classification'],[5,'security','main']]){
   const page=await browser.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
   await page.goto('http://127.0.0.1:8935/?run=live&page='+view);
   const frame=page.frameLocator('.module-frame');await frame.locator(selector).first().waitFor({state:'attached',timeout:35000});
   const embedded=page.frames().find(f=>f.url().includes('/module/'));const path={1:'status',2:'status',3:'assets?limit=1',4:'assets?limit=1',5:'summary'}[id];
   const r=await page.request.get('http://127.0.0.1:8935/module/'+id+'/api/'+path);
   console.log('Module',id,embedded.url(),r.status(),(await embedded.locator('h1').first().innerText()).slice(0,75));
   if(id===1){await embedded.evaluate(()=>window.chartMarker='preserved');await page.locator('summary').first().click();await page.waitForFunction(()=>document.querySelector('details')?.open);await page.waitForTimeout(16000);assert.equal(await embedded.evaluate(()=>window.chartMarker),'preserved');assert.equal(await page.locator('details').first().getAttribute('open'),'');console.log('Chart document and expanded detail preserved across polling');}
   if(id===4&&r.ok())await frame.locator('#classification').waitFor({state:'visible',timeout:25000});
   assert.deepEqual(errors,[]);await page.close();
  }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
