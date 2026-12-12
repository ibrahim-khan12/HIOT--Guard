'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const context={window:{}};vm.createContext(context);vm.runInContext(fs.readFileSync(__dirname+'/presentation.js','utf8'),context);const p=context.window.Presentation;
test('medical denominator excludes services, multicast and IPv6 addresses',()=>{
 const a=role=>({configured:{records:role?[{role}]:[]}});
 assert.equal(p.group(a('pump')),'Medical candidates');
 assert.equal(p.group(a('pacs')),'Workstations and services');
 assert.equal(p.group({...a(),ip:'fe80::1'}),'Other observed addresses');
 assert.equal(p.group({...a(),ip:'ff02::2'}),'Other observed addresses');
});
test('uncertainty cannot use verified-success colour',()=>{
 for(const text of ['unknown','unverified','insufficient evidence','unavailable'])assert.equal(p.tone(text),'warn');
 assert.equal(p.tone('critical'),'alert');assert.equal(p.tone('Detected'),'success');
});
test('ambiguity remains distinct from insufficient or unsupported evidence',()=>{
 assert.equal(p.reason({reason:'shared_heart_rate_evidence'}),'Ambiguous evidence');
 assert.equal(p.reason({reason:'no_verified_capture_for_endpoint'}),'Insufficient evidence');
 assert.equal(p.reason({reason:'no_supported_acknowledged_workflow'}),'No supported clinical workflow');
});
