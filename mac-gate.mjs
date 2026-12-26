// Mac Developer ID signing lane (DDK-MAC-CLIENT-20261226). Separate from the mobile store lane: gate.mjs and release.yml are untouched.
// The reviewed plan binds the exact unsigned app bytes, the driver bytes and the signing certificate fingerprint before any secret is supplied.
// Nothing is published from here: the signed files and the receipt leave only as artifacts sealed with the plan key.
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync,execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {sha256,requireGate,validateHistory,seal,unseal,boundedBody} from './gate.mjs';

const REPO='A1STUDIO0323/A1PROGRAM-DEPLOY-GATE';
const hash=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const sha=value=>typeof value==='string'&&/^[a-f0-9]{40}$/.test(value);
export const MAC_ACTION='MAC_DEVELOPER_ID';
// Every byte the driver may read. Anything else in a plan is refused.
export const MAC_FILES={required:['deploy.mjs','sign-app.mjs','gate.mjs','mac-gate.mjs','unsigned.zip'],optional:['dmg-look.zip','DeveloperIDG2CA.cer']};
export const GATE_COPIES=['gate.mjs','mac-gate.mjs'];
export const resultNames=version=>['A1Runner-Mac-'+version+'.zip','A1Runner-Mac-'+version+'.dmg','latest-mac.yml'];

export function validateMacPlan(plan){
  requireGate(plan?.schema===1&&/^[a-z0-9-]{8,80}$/.test(plan.id||''),'E_GATE_PLAN');
  requireGate(sha(plan.sourceSha)&&sha(plan.controlSha)&&sha(plan.gateSha),'E_GATE_SOURCE');
  requireGate(/^\d+\.\d+\.\d+$/.test(plan.version||''),'E_GATE_VERSION');
  requireGate(hash(plan.payloadSha256)&&hash(plan.cipherSha256),'E_GATE_HASH');
  requireGate(plan.action===MAC_ACTION,'E_GATE_ACTION');
  requireGate(plan.bundleId==='kr.a1studio.runner','E_GATE_SCOPE');
  requireGate(/^[A-Z0-9]{10}$/.test(plan.signing?.teamId||'')&&/^[0-9A-F]{40}$/.test(plan.signing?.certificateSha1||'')&&Object.keys(plan.signing).length===2,'E_GATE_SIGNING');
  requireGate(hash(plan.macUnsignedSha256),'E_GATE_ARTIFACT');
  const e=plan.artifactEvidence;
  // The HOME stage verified the owner's Codemagic build record (app, yaml workflow, free M2, main commit, finished, no remote access, checks passed)
  // and downloaded the exact unsigned bytes; the gate binds those hashes to the sealed bundle.
  requireGate(e?.transport==='codemagic-v1'&&e.repository==='A1STUDIO0323/A1PROGRAM-HOME'&&e.sourceSha===plan.sourceSha&&e.workflow==='codemagic.yaml#ddk-mac-client-unsigned'&&
    /^[a-f0-9]{24}$/.test(e.buildId||'')&&/^[a-f0-9]{24}$/.test(e.appId||'')&&e.instanceType==='mac_mini_m2'&&e.unsignedSha256===plan.macUnsignedSha256&&hash(e.metaSha256)&&hash(e.buildRecordSha256),'E_GATE_BUILD_PROVENANCE');
  requireGate(typeof plan.expiresAt==='string'&&Number.isFinite(Date.parse(plan.expiresAt)),'E_GATE_EXPIRY');
  requireGate(Array.isArray(plan.files)&&plan.files.length>=MAC_FILES.required.length&&plan.files.length<=MAC_FILES.required.length+MAC_FILES.optional.length,'E_GATE_FILES');
  const seen=new Set();
  for(const file of plan.files){
    requireGate(typeof file?.path==='string'&&(MAC_FILES.required.includes(file.path)||MAC_FILES.optional.includes(file.path))&&!seen.has(file.path)&&hash(file.sha256),'E_GATE_PATH');
    seen.add(file.path);
  }
  requireGate(MAC_FILES.required.every(name=>seen.has(name)),'E_GATE_DRIVER');
  requireGate(plan.files.find(x=>x.path==='unsigned.zip').sha256===plan.macUnsignedSha256,'E_GATE_ARTIFACT');
  return plan;
}
export function validateMacContext(plan,context){
  validateMacPlan(plan);
  requireGate(context.repository===REPO&&context.ref==='refs/heads/main','E_GATE_REF');
  requireGate(context.event==='workflow_dispatch'&&context.actor==='A1STUDIO0323','E_GATE_ACTOR');
  requireGate(context.confirm===plan.action&&context.sha===plan.gateSha,'E_GATE_APPROVAL_SCOPE');
  requireGate(context.runAttempt==='1','E_GATE_RERUN_REQUIRES_NEW_PLAN');
  requireGate(context.planSha256===sha256(Buffer.from(JSON.stringify(plan))),'E_GATE_PLAN_HASH');
  requireGate(Date.parse(plan.expiresAt)>context.now&&Date.parse(plan.expiresAt)<=context.now+24*60*60*1000,'E_GATE_EXPIRED');
}
export function verifyMacGateCopies(plan,blobs){
  for(const name of GATE_COPIES)requireGate(plan.files.find(x=>x.path===name)?.sha256===sha256(blobs[name]),'E_GATE_SELF_COPY');
}
// The unsigned app is hundreds of megabytes, so the bundle is binary (not base64 JSON): "MP01" then, per file, name length, name, byte length, bytes.
export function packBundle(files){
  const parts=[Buffer.from('MP01')];
  for(const file of files){
    const name=Buffer.from(file.path,'utf8'),head=Buffer.alloc(10);
    requireGate(Buffer.isBuffer(file.bytes)&&name.length>0&&name.length<200,'E_GATE_PAYLOAD');
    head.writeUInt16BE(name.length,0);head.writeBigUInt64BE(BigInt(file.bytes.length),2);
    parts.push(head,name,file.bytes);
  }
  return Buffer.concat(parts);
}
export function unpackBundle(plaintext,plan,target){
  requireGate(Buffer.isBuffer(plaintext)&&plaintext.subarray(0,4).toString()==='MP01','E_GATE_PAYLOAD');
  const expected=new Map(plan.files.map(file=>[file.path,file.sha256])),buffers=[];
  let at=4;
  while(at<plaintext.length){
    requireGate(at+10<=plaintext.length,'E_GATE_PAYLOAD');
    const nameLength=plaintext.readUInt16BE(at),size=Number(plaintext.readBigUInt64BE(at+2));at+=10;
    requireGate(Number.isSafeInteger(size)&&at+nameLength+size<=plaintext.length,'E_GATE_PAYLOAD');
    const name=plaintext.subarray(at,at+nameLength).toString('utf8');at+=nameLength;
    const bytes=plaintext.subarray(at,at+size);at+=size;
    requireGate(expected.has(name),'E_GATE_UNEXPECTED_FILE');
    requireGate(sha256(bytes)===expected.get(name),'E_GATE_FILE_HASH');
    expected.delete(name);buffers.push([name,bytes]);
  }
  requireGate(expected.size===0&&!fs.existsSync(target),'E_GATE_TARGET');
  fs.mkdirSync(target,{mode:0o700});
  for(const [name,bytes] of buffers)fs.writeFileSync(path.join(target,name),bytes,{flag:'wx',mode:0o600});
}
// After the driver: the receipt is always sealed; the signed files are sealed only when the receipt confirms success and names exactly these bytes.
export function sealResults({target,plan,key,status,output}){
  const receiptPath=path.join(target,'receipt.json');
  if(!fs.existsSync(receiptPath))return {confirmed:false};
  const raw=fs.readFileSync(receiptPath);
  requireGate(raw.length<1024*1024,'E_GATE_RECEIPT_SIZE');
  fs.mkdirSync(output,{recursive:true,mode:0o700});
  fs.writeFileSync(path.join(output,'receipt.sealed'),seal(raw,key,plan.id+'.receipt'),{mode:0o600,flag:'wx'});
  let receipt;try{receipt=JSON.parse(raw);}catch{return {confirmed:false};}
  if(status!==0||receipt?.ok!==true)return {confirmed:false};
  requireGate(receipt.planId===plan.id&&receipt.action===plan.action&&receipt.sourceSha===plan.sourceSha&&receipt.version===plan.version,'E_GATE_RECEIPT_SCOPE');
  const names=resultNames(plan.version);
  requireGate(Array.isArray(receipt.files)&&receipt.files.length===names.length&&names.every((name,i)=>receipt.files[i]?.name===name&&hash(receipt.files[i].sha256)),'E_GATE_RESULT_FILES');
  requireGate(fs.readdirSync(path.join(target,'out')).sort().join()===[...names].sort().join(),'E_GATE_RESULT_FILES');
  for(const file of receipt.files){
    const bytes=fs.readFileSync(path.join(target,'out',file.name));
    requireGate(bytes.length>0&&bytes.length<1024*1024*1024&&sha256(bytes)===file.sha256,'E_GATE_RESULT_HASH');
    fs.writeFileSync(path.join(output,file.name+'.sealed'),seal(bytes,key,plan.id+'.result.'+file.name),{mode:0o600,flag:'wx'});
  }
  return {confirmed:true};
}
async function run(){
  const planId=process.env.PLAN_ID;
  requireGate(/^[a-z0-9-]{8,80}$/.test(planId||''),'E_GATE_PLAN_ID');
  const base=`https://github.com/${REPO}/releases/download/${planId}`;
  const planResponse=await fetch(base+'/plan.json',{signal:AbortSignal.timeout(30000)});
  requireGate(planResponse.ok,'E_GATE_PLAN_DOWNLOAD');
  const plan=JSON.parse((await boundedBody(planResponse,65536)).toString('utf8'));
  requireGate(plan.id===planId,'E_GATE_PLAN_ID');
  validateMacContext(plan,{
    repository:process.env.GITHUB_REPOSITORY,ref:process.env.GITHUB_REF,event:process.env.GITHUB_EVENT_NAME,
    actor:process.env.GITHUB_ACTOR,sha:process.env.GITHUB_SHA,confirm:process.env.CONFIRM,
    runAttempt:process.env.GITHUB_RUN_ATTEMPT,planSha256:process.env.PLAN_SHA256,now:Date.now()
  });
  const root=path.dirname(fileURLToPath(import.meta.url));
  verifyMacGateCopies(plan,Object.fromEntries(GATE_COPIES.map(name=>[name,execFileSync('git',['show',plan.gateSha+':'+name],{cwd:root})])));
  // A lost response never authorizes a replay. A new plan is required even after a cancelled prior run.
  for(let page=1;page<=10;page++){
    const history=await fetch(`https://api.github.com/repos/${REPO}/actions/workflows/mac-release.yml/runs?per_page=100&page=${page}`,{
      headers:{Accept:'application/vnd.github+json',Authorization:'Bearer '+process.env.GH_TOKEN},signal:AbortSignal.timeout(30000)
    });
    requireGate(history.ok,'E_GATE_HISTORY');
    const runs=(await history.json()).workflow_runs;
    validateHistory(plan,runs,process.env.GITHUB_RUN_ID);
    if(runs.length<100)break;
    requireGate(page<10,'E_GATE_HISTORY_LIMIT');
  }
  const command=process.argv[2];
  if(command==='check'){
    if(process.env.GITHUB_STEP_SUMMARY)fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY,
      `## Reviewed immutable Mac signing plan\nAction: ${plan.action}\n\nVersion: ${plan.version}\n\nSource: ${plan.sourceSha}\n\nControl: ${plan.controlSha}\n\nGate: ${plan.gateSha}\n\n`+
      `Certificate SHA-1: ${plan.signing.certificateSha1} (team ${plan.signing.teamId})\n\n`+plan.files.map(x=>`- ${x.path}: ${x.sha256}`).join('\n')+'\n');
    console.log('Mac gate plan validated; no credentials used');return;
  }
  requireGate(command==='deploy','E_GATE_COMMAND');
  requireGate(process.env.ACTIVE_PLAN_SHA256===process.env.PLAN_SHA256,'E_GATE_ACTIVE_PLAN');
  const response=await fetch(base+'/payload.sealed',{signal:AbortSignal.timeout(120000)});
  requireGate(response.ok,'E_GATE_DOWNLOAD');
  const ciphertext=await boundedBody(response,1024*1024*1024);
  const key=Buffer.from(process.env.MAC_PAYLOAD_KEY_BASE64||'','base64');
  const plaintext=unseal(ciphertext,key,plan);
  const temp=fs.realpathSync(process.env.RUNNER_TEMP),target=path.join(temp,'mac-gate-private');
  try{
    unpackBundle(plaintext,plan,target);
    fs.writeFileSync(path.join(target,'plan.json'),JSON.stringify(plan),{flag:'wx',mode:0o600});
    // All driver bytes are bound to the reviewed plan before secrets are supplied. Private tool output is suppressed; only a stable status code is printed.
    const result=spawnSync(process.execPath,['deploy.mjs'],{cwd:target,env:{...process.env,MAC_PAYLOAD_KEY_BASE64:'',GH_TOKEN:'',GITHUB_TOKEN:'',ACTIONS_RUNTIME_TOKEN:'',ACTIONS_ID_TOKEN_REQUEST_TOKEN:''},stdio:'ignore',timeout:50*60*1000});
    const {confirmed}=sealResults({target,plan,key,status:result.status,output:path.join(temp,'mac-result')});
    requireGate(confirmed,'E_GATE_DEPLOY_NOT_CONFIRMED');
    console.log('Approved Mac signing completed; nothing is published by the gate');
  }finally{key.fill(0);plaintext.fill(0);fs.rmSync(target,{recursive:true,force:true});}
}
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  run().catch(error=>{console.error(/^E_GATE_[A-Z_]+$/.test(error.message)?error.message:'E_GATE_FAILED');process.exitCode=1;});
}
