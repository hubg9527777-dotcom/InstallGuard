'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const root=path.join(__dirname,'..');
let count=0, messages=0;
for(const name of fs.readdirSync(root).filter(x=>x.endsWith('.bat'))){
 const b=fs.readFileSync(path.join(root,name));
 for(let i=0;i<b.length;i++){
   assert(b[i]>=32&&b[i]<127||b[i]===9||b[i]===10||b[i]===13,`${name}: invalid byte at ${i}`);
   if(b[i]===13)assert.equal(b[i+1],10,`${name}: isolated CR`);
 }
 const s=b.toString('ascii');
 for(const line of s.split('\r\n')){
   if(line.includes('Console-Text.ps1')){
     assert(line.includes('WindowsPowerShell\\v1.0\\powershell.exe'),name);
     const m=line.match(/-MessageBase64 ([A-Za-z0-9+/=]+)/);assert(m,name);
     const data=Buffer.from(m[1],'base64');assert.equal(data.toString('base64'),m[1]);
     const decoded=new TextDecoder('utf-8',{fatal:true}).decode(data);assert(/[\u3400-\u9fff]/.test(decoded),name);messages++;
   }
 }
 count++;
}
const read=x=>fs.readFileSync(path.join(root,x),'utf8');
assert(read('Check-Console.bat').includes('WindowsPowerShell\\v1.0\\powershell.exe'));
assert(read('Check-Console.bat').includes('Check-Console.ps1'));
assert(!read('Build-Release.ps1').includes("'Check-Console.ps1'"));
for(const name of ['Check-Console.ps1','Console-Text.ps1'])assert.equal(read(name).charCodeAt(0),0xfeff);
assert(read('Check-Console.ps1').includes('[IO.File]::WriteAllText($samplePath'));
assert(read('Check-Console.ps1').includes('Redirected UTF-8 exact match'));
assert(read('Console-Text.ps1').includes('GetConsoleMode($handle'));
assert(read('Start-Protected.ps1').includes('$buildProc.ExitCode -ne 0'));
console.log(`PASS: ${count} BAT files, ${messages} Chinese message payloads, diagnostic and build wiring (static only)`);
