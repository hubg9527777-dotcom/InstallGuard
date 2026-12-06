'use strict';
const assert=require('node:assert/strict'), fs=require('node:fs'), vm=require('node:vm'), path=require('node:path');
const root=path.join(__dirname,'..'), code=fs.readFileSync(path.join(root,'BrowserHelper','popup.js'),'utf8');
const id='a'.repeat(32);
function run(url){const msg={textContent:''},go={hidden:true};vm.runInNewContext(code,{URL,encodeURIComponent,document:{getElementById:(x)=>x==='msg'?msg:go},chrome:{tabs:{query:(q,cb)=>cb([{url}])}}});return {msg,go};}
for(const [host,route] of [['chromewebstore.google.com','/detail/'],['chrome.google.com','/webstore/detail/'],['microsoftedge.microsoft.com','/addons/detail/']]){
  const url='https://'+host+route+'name/'+id;const x=run(url+'?private=1#fragment');assert.equal(x.go.hidden,false);assert.equal(decodeURIComponent(x.go.href.slice('installguard:store/'.length)),url);
}
for(const url of ['http://chromewebstore.google.com/detail/'+id,'https://chromewebstore.google.com.evil.test/detail/'+id,'https://user@chromewebstore.google.com/detail/'+id,'https://chromewebstore.google.com:444/detail/'+id,'https://chromewebstore.google.com/detail/name','chrome://extensions',undefined,'https://chromewebstore.google.com/search/'+id,'https://microsoftedge.microsoft.com/addons/search/'+id,'https://chromewebstore.google.com/detail/'+id+'/extra','https://chrome.google.com/detail/'+id])assert.equal(run(url).go.hidden,true);
const m=JSON.parse(fs.readFileSync(path.join(root,'BrowserHelper','manifest.json'),'utf8'));
assert.equal(m.manifest_version,3);assert.equal(m.permissions,undefined);assert.deepEqual(m.host_permissions,['https://chromewebstore.google.com/*','https://chrome.google.com/*','https://microsoftedge.microsoft.com/*']);
console.log('PASS: 14 browser helper URL cases + manifest scope checks (mock environment)');
