import test from 'node:test';
import assert from 'node:assert/strict';
import handler from './api/proxy.mjs';

process.env.HIOT_BRIDGE_URL = 'https://example-bridge.trycloudflare.com';
process.env.HIOT_BRIDGE_TOKEN = 'bridge-secret';
process.env.HIOT_VIEWER_PASSWORD = 'viewer-secret';
const authorization = 'Basic ' + Buffer.from('team:viewer-secret').toString('base64');
function response() { return { headers:{}, code:200, setHeader(k,v){this.headers[k]=v}, status(n){this.code=n;return this}, json(v){this.body=v;return this}, send(v){this.body=v;return this}, end(){return this} }; }
test('requires viewer authentication and refuses writes before contacting lab', async()=>{
  const previous=globalThis.fetch;globalThis.fetch=()=>{throw Error('must not reach upstream')};
  try {
    const a=response();await handler({headers:{},method:'GET',url:'/'},a);assert.equal(a.code,401);
    const b=response();await handler({headers:{authorization},method:'POST',url:'/api/action'},b);assert.equal(b.code,403);
  } finally {globalThis.fetch=previous}
});
test('preserves mounted path and query, keeps bridge credential server-side', async()=>{
  const previous=globalThis.fetch;let seen;
  globalThis.fetch=async(url,options)=>{seen={url,options};return new Response('{"frames":[7]}',{headers:{'content-type':'application/json'}})};
  try {
    const r=response();await handler({headers:{authorization},method:'GET',url:'/api/proxy?__path=module/2/api/flows&scope=session&limit=25'},r);
    assert.equal(r.code,200);assert.equal(seen.url,'https://example-bridge.trycloudflare.com/module/2/api/flows?scope=session&limit=25');
    assert.equal(seen.options.headers.Authorization,'Bearer bridge-secret');assert.ok(!r.body.toString().includes('bridge-secret'));
  } finally {globalThis.fetch=previous}
});
test('rejects path-based upstream escape', async()=>{
  const r=response();await handler({headers:{authorization},method:'GET',url:'/api/proxy?__path=/evil.example'},r);assert.equal(r.code,404);
});
test('presenter writes require same origin and cannot access arbitrary controls', async()=>{
  process.env.HIOT_PRESENTER_PASSWORD='presenter-test';
  const auth='Basic '+Buffer.from('presenter:presenter-test').toString('base64');
  const headers={authorization:auth,host:'hiot.example',origin:'https://hiot.example'};
  const previous=globalThis.fetch;let sent;
  globalThis.fetch=async(url,options)=>{sent={url,options};return new Response('{"accepted":true}',{headers:{'content-type':'application/json'}})};
  try {
    const wrong=response();await handler({headers:{...headers,origin:'https://other.example'},method:'POST',url:'/api/proxy?__path=api/action&run=live',body:{action:'udp-single'}},wrong);assert.equal(wrong.code,403);
    const arbitrary=response();await handler({headers,method:'POST',url:'/api/proxy?__path=module/1/api/stop',body:{}},arbitrary);assert.equal(arbitrary.code,403);
    assert.equal(sent,undefined);
    const valid=response();await handler({headers,method:'POST',url:'/api/proxy?__path=api/action&run=live',body:{action:'udp-single',request_id:'test'}},valid);
    assert.equal(valid.code,200);assert.equal(sent.options.headers['X-HIoT-Role'],'presenter');assert.equal(sent.options.method,'POST');assert.equal(JSON.parse(sent.options.body).action,'udp-single');
  } finally {globalThis.fetch=previous;delete process.env.HIOT_PRESENTER_PASSWORD}
});
