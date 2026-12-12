const {chromium}=require('../Module 3/tools/node_modules/playwright');
const {spawn}=require('node:child_process'),assert=require('node:assert/strict'),path=require('node:path');
(async()=>{
 const child=spawn(path.resolve('.venv/Scripts/python.exe'),['-m','panel_console','--port','0','--reviews','runs/integrated-panel/layout-reviews.sqlite'],{windowsHide:true});
 const base=await new Promise((resolve,reject)=>{child.stdout.on('data',b=>{const m=String(b).match(/http:\/\/127.0.0.1:\d+/);if(m)resolve(m[0])});child.on('error',reject)});
 const browser=await chromium.launch({channel:'chrome',headless:true});
 try{
  for(const [id,name] of [[1,'testbed'],[2,'monitor'],[3,'assets'],[4,'classification'],[5,'security']]){
   const p=await browser.newPage({viewport:{width:1440,height:950}}),errors=[];p.on('pageerror',e=>errors.push(e.message));
   await p.goto(base+'/?run=live&page='+name);
   await p.locator('.module-frame').waitFor();const frame=p.frameLocator('.module-frame');
   await frame.locator('script[src$="module-content.js"]').waitFor({state:'attached'});
   const f=p.frames().find(f=>f.url().includes('/module/'));await f.waitForFunction(()=>document.readyState==='complete');await f.locator('#module-document').waitFor();
   assert.equal(await f.locator('body>aside:visible,.sidebar:visible,.shell>.session:visible').count(),0);if(id===1)assert.equal(await f.locator('.shell').evaluate(e=>getComputedStyle(e).display),'block');
   if(id>=3)assert.ok(await f.locator('.native-tabs').isVisible());
   if(id===4)await f.locator('#classification').waitFor({state:'visible'});assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   await p.waitForTimeout(1800);const height=await p.locator('.module-frame').evaluate(e=>e.getBoundingClientRect().height);await p.waitForTimeout(1800);assert.ok(Math.abs(await p.locator('.module-frame').evaluate(e=>e.getBoundingClientRect().height)-height)<100,'Stable content height');await p.screenshot({path:'runs/integrated-panel/browser/module-'+id+'-unified.png'});
   await p.setViewportSize({width:390,height:844});
   await p.waitForTimeout(700);
   if(id===4)await f.locator('#classification').waitFor({state:'visible'});assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
   await p.route('**/module/'+id+'/api/**',r=>r.fulfill({status:503,contentType:'application/json',body:JSON.stringify({error:'Module service is offline'})}));await f.evaluate(async()=>{try{await fetch(location.pathname+'api/'+(location.pathname.includes('/5/')?'summary':'status'))}catch{}});await f.locator('.module-connection').waitFor({state:'visible'});if(id===1)assert.equal(await f.locator('body').getAttribute('data-input-state'),'unavailable');assert.deepEqual(errors,[]);
   console.log('PASS Unified Module '+id+', desktop and mobile, single sidebar');
   await p.close();
  }
 }finally{await browser.close();child.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
