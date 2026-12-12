const {chromium}=require('../Module 3/tools/node_modules/playwright'),assert=require('node:assert/strict');
(async()=>{const browser=await chromium.launch({channel:'chrome',headless:true});try{
for(const view of ['assets','classification']){
 const page=await browser.newPage(),errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto('http://127.0.0.1:8935/?run=live&page='+view);
 const f=page.frameLocator('.module-frame');await f.locator('#module-document').waitFor();
 if(view==='assets')await f.getByRole('button',{name:'Device classification',exact:true}).click();
 const panel=f.locator('section.panel').filter({hasText:'Live clinical assessments'});
 await panel.locator('tbody tr').first().waitFor({timeout:60000});
 const count=await panel.locator('tbody tr').count();assert.ok(count>0);
 const text=await panel.innerText();assert.ok(text.includes('10.77.20.20'));assert.deepEqual(errors,[]);
 console.log(view,count+' classification rows');await page.screenshot({path:'runs/integrated-panel/browser/classification-from-'+view+'.png'});await page.close();
}
}finally{await browser.close()}})().catch(e=>{console.error(e);process.exitCode=1});
