import { createRequire } from 'node:module';
import fs from 'node:fs/promises';
import path from 'node:path';
const require = createRequire(import.meta.url);
const {chromium} = require(process.env.RUNTIME_NODE_MODULES
  ? path.join(process.env.RUNTIME_NODE_MODULES, 'playwright') : 'playwright');
const output = path.resolve(process.argv[2] || 'runs/module2-browser');
await fs.mkdir(output, {recursive:true});
const browser = await chromium.launch({headless:true, channel:'chrome'});
const report = {started:Date.now()/1000, checks:[], errors:[]};
function check(name, condition, facts={}) {
  report.checks.push({name,passed:!!condition,...facts});
  if(!condition) throw Error(name);
}
try {
  const page = await browser.newPage({viewport:{width:1440,height:1000},acceptDownloads:true});
  page.on('pageerror', error=>report.errors.push(error.message));
  await page.goto('http://127.0.0.1:8878/#connections');
  await page.waitForFunction(()=>document.querySelectorAll('#flowRows tr[data-id]').length>0, null, {timeout:60000});
  check('Desktop history loads actual records', await page.locator('#flowRows tr[data-id]').count()>0);
  const firstId = await page.locator('#flowRows tr[data-id]').first().getAttribute('data-id');
  await page.locator('#flowNext').click();
  await page.waitForFunction(id=>document.querySelector('#flowRows tr[data-id]')?.dataset.id!==id, firstId);
  check('Older connection cursor page advances', (await page.locator('#flowPageLabel').textContent()).includes('2'));
  await page.locator('#flowLatest').click();
  await page.getByRole('link',{name:'Capture evidence',exact:true}).click();
  await page.locator('#captureNext').click();
  await page.waitForFunction(()=>document.getElementById('captureCount').textContent.startsWith('11-'));
  check('Capture database pagination advances', (await page.locator('#captureCount').textContent()).startsWith('11-'));
  await page.getByRole('link',{name:'Connections',exact:true}).click();
  await page.locator('#search').fill('10.77.20.20');
  await page.locator('#protocol').selectOption('HL7/MLLP');
  await page.waitForFunction(()=>document.querySelectorAll('#flowRows tr[data-id]').length>0 &&
    [...document.querySelectorAll('#flowRows tr[data-id]')].every(r=>r.textContent.includes('10.77.20.20')&&r.textContent.includes('HL7/MLLP')));
  await page.locator('#flowRows tr[data-id]').first().press('Enter');
  check('Keyboard selection opens packet evidence', await page.locator('#detail').isVisible() && (await page.locator('#detail').textContent()).includes('frame'));
  const [download] = await Promise.all([page.waitForEvent('download'), page.locator('#export').click()]);
  const exported = path.join(output,'filtered-flows.jsonl');
  await download.saveAs(exported);
  const rows = (await fs.readFile(exported,'utf8')).trim().split('\n').filter(Boolean).map(JSON.parse);
  check('Streamed JSONL matches clinical filter', rows.length>0 && rows.every(r=>
    (r.source_ip==='10.77.20.20'||r.destination_ip==='10.77.20.20')&&r.evidence.some(e=>e.protocol==='HL7/MLLP')), {rows:rows.length});
  await page.screenshot({path:path.join(output,'desktop.png'), fullPage:true});
  const mobile = await browser.newPage({viewport:{width:390,height:844},isMobile:true,deviceScaleFactor:1});
  mobile.on('pageerror',error=>report.errors.push(error.message));
  await mobile.goto('http://127.0.0.1:8878/#health');
  await mobile.waitForFunction(()=>document.getElementById('healthRows').textContent.includes('pump'),null,{timeout:60000});
  check('Mobile sensor view opens without page-level overflow', await mobile.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  await mobile.screenshot({path:path.join(output,'mobile.png'),fullPage:true});
  check('No browser JavaScript errors',report.errors.length===0);
  report.passed=true;
} catch(error) {
  report.passed=false;
  report.failure=error.message;
  process.exitCode=1;
} finally {
  await browser.close();
  report.finished=Date.now()/1000;
  await fs.writeFile(path.join(output,'browser-report.json'),JSON.stringify(report,null,2));
  console.log(JSON.stringify(report,null,2));
}
