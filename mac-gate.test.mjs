import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {sha256,seal,unseal,validatePlan,validateHistory} from './gate.mjs';
import {MAC_ACTION,MAC_FILES,GATE_COPIES,resultNames,validateMacPlan,validateMacContext,verifyMacGateCopies,packBundle,unpackBundle,sealResults} from './mac-gate.mjs';

const now=Date.parse('2026-12-26T05:00:00Z');
const bodies={'deploy.mjs':Buffer.from('export const driver=1;'),'sign-app.mjs':Buffer.from('export const sign=1;'),'gate.mjs':Buffer.from('gate'),'mac-gate.mjs':Buffer.from('mac-gate'),'unsigned.zip':crypto.randomBytes(4096),'dmg-look.zip':Buffer.from('look')};
const files=Object.entries(bodies).map(([path,bytes])=>({path,bytes}));
const plain=packBundle(files),key=crypto.randomBytes(32),cipher=seal(plain,key,'mac-release-1-2-3');
const sample=()=>({schema:1,id:'mac-release-1-2-3',sourceSha:'a'.repeat(40),controlSha:'d'.repeat(40),gateSha:'b'.repeat(40),version:'1.2.3',payloadSha256:sha256(plain),cipherSha256:sha256(cipher),
  action:MAC_ACTION,bundleId:'kr.a1studio.runner',signing:{teamId:'ABCDE12345',certificateSha1:'A'.repeat(40)},macUnsignedSha256:sha256(bodies['unsigned.zip']),
  artifactEvidence:{repository:'A1STUDIO0323/A1PROGRAM-HOME',sourceSha:'a'.repeat(40),transport:'codemagic-v1',workflow:'codemagic.yaml#ddk-mac-client-unsigned',buildId:'6'.repeat(24),appId:'7'.repeat(24),instanceType:'mac_mini_m2',unsignedSha256:sha256(bodies['unsigned.zip']),metaSha256:'c'.repeat(64),buildRecordSha256:'e'.repeat(64)},
  expiresAt:new Date(now+60*60*1000).toISOString(),files:files.map(f=>({path:f.path,sha256:sha256(f.bytes)}))});
const context=plan=>({repository:'A1STUDIO0323/A1PROGRAM-DEPLOY-GATE',ref:'refs/heads/main',event:'workflow_dispatch',actor:'A1STUDIO0323',sha:plan.gateSha,confirm:plan.action,runAttempt:'1',planSha256:sha256(Buffer.from(JSON.stringify(plan))),now});
const tmp=()=>fs.mkdtempSync(path.join(os.tmpdir(),'mac-gate-'));

test('exact approved Mac plan and authenticated decryption',()=>{
  const plan=sample();validateMacPlan(plan);validateMacContext(plan,context(plan));
  assert.deepEqual(unseal(cipher,key,plan),plain);
  // The dmg look and the intermediate certificate are optional; nothing else may be added.
  const p=sample();p.files=p.files.filter(f=>f.path!=='dmg-look.zip');validateMacPlan(p);
});
test('a Mac plan is never accepted by the mobile lane and a mobile action never by the Mac lane',()=>{
  assert.throws(()=>validatePlan(sample()),/E_GATE_ACTION/);
  for(const action of ['MA_TESTFLIGHT','MG_INTERNAL_ALPHA','MAC_APP_STORE',''])assert.throws(()=>validateMacPlan({...sample(),action}),/E_GATE_ACTION/);
});
for(const [name,field,value] of [
  ['fork','repository','attacker/fork'],['branch','ref','refs/heads/other'],['pull request','event','pull_request'],
  ['other user','actor','attacker'],['unreviewed gate','sha','c'.repeat(40)],['wrong action','confirm','MA_TESTFLIGHT'],
  ['rerun','runAttempt','2'],['changed plan','planSha256','f'.repeat(64)],['expired','now',now+25*60*60*1000],['too far ahead','now',now-24*60*60*1000]
])test('reject '+name,()=>{const p=sample();assert.throws(()=>validateMacContext(p,{...context(p),[field]:value}),/^Error: E_GATE_/);});
for(const [name,change,code] of [
  ['other app',p=>{p.bundleId='kr.a1program.m';},/E_GATE_SCOPE/],
  ['team format',p=>{p.signing.teamId='abcde12345';},/E_GATE_SIGNING/],
  ['certificate fingerprint format',p=>{p.signing.certificateSha1='a'.repeat(40);},/E_GATE_SIGNING/],
  ['certificate by name',p=>{p.signing.identity='Developer ID Application: X';},/E_GATE_SIGNING/],
  ['no signing scope',p=>{delete p.signing;},/E_GATE_SIGNING/],
  ['unsigned hash not bound to the bundle',p=>{p.macUnsignedSha256='0'.repeat(64);p.artifactEvidence.unsignedSha256='0'.repeat(64);},/E_GATE_ARTIFACT/],
  ['evidence for other bytes',p=>{p.artifactEvidence.unsignedSha256='0'.repeat(64);},/E_GATE_BUILD_PROVENANCE/],
  ['evidence for other commit',p=>{p.artifactEvidence.sourceSha='9'.repeat(40);},/E_GATE_BUILD_PROVENANCE/],
  ['mobile workflow evidence',p=>{p.artifactEvidence.workflow='codemagic.yaml#ddk-ma-unsigned';},/E_GATE_BUILD_PROVENANCE/],
  ['paid machine',p=>{p.artifactEvidence.instanceType='mac_mini_m4';},/E_GATE_BUILD_PROVENANCE/],
  ['no evidence',p=>{delete p.artifactEvidence;},/E_GATE_BUILD_PROVENANCE/],
  ['version',p=>{p.version='1.2';},/E_GATE_VERSION/],
  ['source',p=>{p.sourceSha='main';},/E_GATE_SOURCE/],
  ['missing driver',p=>{p.files=p.files.filter(f=>f.path!=='sign-app.mjs');p.files.push({path:'DeveloperIDG2CA.cer',sha256:'a'.repeat(64)});},/E_GATE_DRIVER/],
  ['missing gate copy',p=>{p.files=p.files.filter(f=>f.path!=='mac-gate.mjs'&&f.path!=='dmg-look.zip');},/E_GATE_FILES/],
  ['duplicate file',p=>{p.files[5]={...p.files[0]};},/E_GATE_PATH/],
])test('reject changed Mac scope: '+name,()=>{const p=sample();change(p);assert.throws(()=>validateMacPlan(p),code);});
for(const file of ['../escape','/absolute','extra.mjs','node_modules/x.js','plan.json','receipt.json','key.p8','id.p12','out/A1Runner-Mac-1.2.3.zip'])
  test('reject any file outside the fixed Mac list: '+file,()=>{const p=sample();p.files.push({path:file,sha256:'a'.repeat(64)});assert.throws(()=>validateMacPlan(p),/E_GATE_(PATH|FILES)/);});
test('the fixed list holds no key material name',()=>{
  for(const name of [...MAC_FILES.required,...MAC_FILES.optional])assert(!/\.(?:p8|p12|pfx|jks|key|pem)$/i.test(name),name);
  assert.deepEqual(GATE_COPIES,['gate.mjs','mac-gate.mjs']);
});
test('gate copies must be the reviewed gate commit bytes',()=>{
  const p=sample();verifyMacGateCopies(p,{'gate.mjs':bodies['gate.mjs'],'mac-gate.mjs':bodies['mac-gate.mjs']});
  assert.throws(()=>verifyMacGateCopies(p,{'gate.mjs':bodies['gate.mjs'],'mac-gate.mjs':Buffer.from('changed')}),/E_GATE_SELF_COPY/);
  assert.throws(()=>verifyMacGateCopies(p,{'gate.mjs':Buffer.from('changed'),'mac-gate.mjs':bodies['mac-gate.mjs']}),/E_GATE_SELF_COPY/);
});
test('replay is refused per plan in the Mac workflow history',()=>{
  const p=sample();validateHistory(p,[{id:5,display_title:'other / MAC_DEVELOPER_ID'},{id:9,display_title:p.id+' / '+p.action}],'9');
  assert.throws(()=>validateHistory(p,[{id:5,display_title:p.id+' / '+p.action}],'9'),/E_GATE_PLAN_PREVIOUSLY_ATTEMPTED/);
});
test('binary bundle round trip writes only the planned bytes',()=>{
  const d=tmp();
  try{
    const plan=sample(),target=path.join(d,'private');unpackBundle(plain,plan,target);
    assert.deepEqual(fs.readdirSync(target).sort(),Object.keys(bodies).sort());
    for(const [name,bytes] of Object.entries(bodies))assert.deepEqual(fs.readFileSync(path.join(target,name)),bytes);
    assert.throws(()=>unpackBundle(plain,plan,target),/E_GATE_TARGET/); // never overwrite
  }finally{fs.rmSync(d,{recursive:true,force:true});}
});
test('bundle tampering is refused before anything is written',()=>{
  const d=tmp(),plan=sample(),target=path.join(d,'private');
  try{
    const swap=(name,bytes)=>packBundle(files.map(f=>f.path===name?{path:name,bytes}:f));
    for(const [bad,code] of [
      [swap('deploy.mjs',Buffer.from('export const driver=2;')),/E_GATE_FILE_HASH/],
      [packBundle([...files,{path:'extra.mjs',bytes:Buffer.from('x')}]),/E_GATE_UNEXPECTED_FILE/],
      [packBundle([...files,files[0]]),/E_GATE_UNEXPECTED_FILE/],
      [packBundle(files.slice(1)),/E_GATE_TARGET/],
      [plain.subarray(0,plain.length-1),/E_GATE_PAYLOAD/],
      [Buffer.concat([plain,Buffer.from([0,1])]),/E_GATE_PAYLOAD/],
      [Buffer.concat([Buffer.from('XX01'),plain.subarray(4)]),/E_GATE_PAYLOAD/],
      [Buffer.from(JSON.stringify({schema:1,files:[]})),/E_GATE_PAYLOAD/],
    ]){assert.throws(()=>unpackBundle(bad,plan,target),code);assert(!fs.existsSync(target));}
    assert.throws(()=>unseal(Buffer.concat([cipher.subarray(0,40),Buffer.from([cipher[40]^1]),cipher.subarray(41)]),key,plan),/E_GATE_/);
    assert.throws(()=>unseal(cipher,crypto.randomBytes(32),plan),/E_GATE_DECRYPT/);
  }finally{fs.rmSync(d,{recursive:true,force:true});}
});

// What the driver leaves behind
function driven(d,over={}){
  const plan=sample(),target=path.join(d,'private'),names=resultNames(plan.version);
  fs.mkdirSync(path.join(target,'out'),{recursive:true});
  const out=Object.fromEntries(names.map(n=>[n,crypto.randomBytes(300)]));
  for(const [n,b] of Object.entries(out))fs.writeFileSync(path.join(target,'out',n),b);
  const receipt={schema:1,planId:plan.id,action:plan.action,sourceSha:plan.sourceSha,version:plan.version,ok:true,files:names.map(n=>({name:n,sha256:sha256(out[n]),size:300})),...over};
  fs.writeFileSync(path.join(target,'receipt.json'),JSON.stringify(receipt));
  return {plan,target,out,receipt,output:path.join(d,'mac-result')};
}
const open=(cipherBytes,aad)=>{const d=crypto.createDecipheriv('aes-256-gcm',key,cipherBytes.subarray(4,16),{authTagLength:16});d.setAAD(Buffer.from(aad));d.setAuthTag(cipherBytes.subarray(16,32));return Buffer.concat([d.update(cipherBytes.subarray(32)),d.final()]);};
test('success seals the receipt and exactly the three signed files, each bound to the plan and its own name',()=>{
  const d=tmp();
  try{
    const s=driven(d);assert.deepEqual(sealResults({target:s.target,plan:s.plan,key,status:0,output:s.output}),{confirmed:true});
    assert.deepEqual(fs.readdirSync(s.output).sort(),[...resultNames('1.2.3').map(n=>n+'.sealed'),'receipt.sealed'].sort());
    assert.deepEqual(JSON.parse(open(fs.readFileSync(path.join(s.output,'receipt.sealed')),s.plan.id+'.receipt')),s.receipt);
    for(const [n,b] of Object.entries(s.out)){
      const sealed=fs.readFileSync(path.join(s.output,n+'.sealed'));assert.deepEqual(open(sealed,s.plan.id+'.result.'+n),b);
      assert.throws(()=>open(sealed,s.plan.id+'.result.latest-mac.yml.x')); // a sealed file cannot be passed off under another name or plan
      assert(!sealed.includes(b.subarray(0,32)));
    }
  }finally{fs.rmSync(d,{recursive:true,force:true});}
});
test('failure seals only the receipt; no signed file leaves',()=>{
  for(const [over,status] of [[{ok:false,failedStep:'공증',code:'E_MAC_NOTARY_REJECTED',files:undefined},1],[{},1],[{ok:false},0],[{ok:'true'},0]]){
    const d=tmp();
    try{const s=driven(d,over);assert.deepEqual(sealResults({target:s.target,plan:s.plan,key,status,output:s.output}),{confirmed:false});assert.deepEqual(fs.readdirSync(s.output),['receipt.sealed']);}
    finally{fs.rmSync(d,{recursive:true,force:true});}
  }
  const d=tmp();
  try{fs.mkdirSync(path.join(d,'private'));assert.deepEqual(sealResults({target:path.join(d,'private'),plan:sample(),key,status:0,output:path.join(d,'mac-result')}),{confirmed:false});assert(!fs.existsSync(path.join(d,'mac-result')));}
  finally{fs.rmSync(d,{recursive:true,force:true});}
});
test('a receipt that does not match the plan or the bytes on disk is refused',()=>{
  for(const [change,code] of [
    [s=>({...s.receipt,version:'9.9.9'}),/E_GATE_RECEIPT_SCOPE/],
    [s=>({...s.receipt,sourceSha:'9'.repeat(40)}),/E_GATE_RECEIPT_SCOPE/],
    [s=>({...s.receipt,planId:'other-plan-1'}),/E_GATE_RECEIPT_SCOPE/],
    [s=>({...s.receipt,files:s.receipt.files.slice(0,2)}),/E_GATE_RESULT_FILES/],
    [s=>({...s.receipt,files:[s.receipt.files[1],s.receipt.files[0],s.receipt.files[2]]}),/E_GATE_RESULT_FILES/],
    [s=>({...s.receipt,files:s.receipt.files.map((f,i)=>i?f:{...f,name:'../receipt.json'})}),/E_GATE_RESULT_FILES/],
    [s=>({...s.receipt,files:s.receipt.files.map((f,i)=>i?f:{...f,sha256:'0'.repeat(64)})}),/E_GATE_RESULT_HASH/],
    [s=>{fs.writeFileSync(path.join(s.target,'out','extra.bin'),'x');return s.receipt;},/E_GATE_RESULT_FILES/],
    [s=>{fs.rmSync(path.join(s.target,'out','latest-mac.yml'));return s.receipt;},/E_GATE_RESULT_FILES/],
  ]){
    const d=tmp();
    try{const s=driven(d);fs.writeFileSync(path.join(s.target,'receipt.json'),JSON.stringify(change(s)));assert.throws(()=>sealResults({target:s.target,plan:s.plan,key,status:0,output:s.output}),code);}
    finally{fs.rmSync(d,{recursive:true,force:true});}
  }
});
test('workflow: Mac lane uses the protected environment, its own key slot, and never the mobile payload key',()=>{
  const y=fs.readFileSync(new URL('./.github/workflows/mac-release.yml',import.meta.url),'utf8');
  assert.match(y,/run-name: \$\{\{ inputs\.plan_id \}\} \/ \$\{\{ inputs\.confirm \}\}/);assert.match(y,/options: \[MAC_DEVELOPER_ID\]\n/);
  assert.match(y,/environment: mobile-store-release\n\s+runs-on: macos-15\n/);assert.equal((y.match(/environment:/g)||[]).length,1);
  assert.match(y,/if: github\.repository == 'A1STUDIO0323\/A1PROGRAM-DEPLOY-GATE' && github\.ref == 'refs\/heads\/main' && github\.actor == 'A1STUDIO0323'/);
  assert.match(y,/permissions:\n  contents: read\n  actions: read\n/);
  const validate=y.slice(y.indexOf('  validate:'),y.indexOf('  deploy:'));assert(!/secrets\./.test(validate));
  assert(!/secrets\.PAYLOAD_KEY_BASE64|MOBILE_PAYLOAD_PLAN_SHA256|ANDROID_|PLAY_SERVICE/.test(y));
  assert.deepEqual([...y.matchAll(/secrets\.([A-Z0-9_]+)/g)].map(m=>m[1]).sort(),['APPLE_TEAM_ID','APPSTORE_API_ISSUER_ID','APPSTORE_API_KEY_ID','APPSTORE_API_PRIVATE_KEY','MAC_DEVELOPER_ID_P12_BASE64','MAC_DEVELOPER_ID_P12_PASSWORD','MAC_PAYLOAD_KEY_BASE64']);
  for(const use of y.matchAll(/uses: (\S+)/g))assert.match(use[1],/@[a-f0-9]{40}$/); // pinned actions only
  assert(!/pull_request|push:|schedule:/.test(y));
  // The existing mobile lane is unchanged by this file
  const mobile=fs.readFileSync(new URL('./.github/workflows/release.yml',import.meta.url),'utf8');assert(!/MAC_/.test(mobile));
});
