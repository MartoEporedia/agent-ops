'use strict';
// Outbound-only: read existing artifacts and publish their reduced representation.
const fs=require('node:fs');
const {setTimeout:sleep}=require('node:timers/promises');
const {createHash}=require('node:crypto');
const {historyPoints}=require('../brief/model');
const {summarize}=require('./assessment');

function readFile(path,secret=false){
  const flags=fs.constants;
  const fd=fs.openSync(path,flags.O_RDONLY|flags.O_NOFOLLOW|flags.O_NONBLOCK);
  try{
    const before=fs.fstatSync(fd);
    if(!before.isFile()||before.size>(secret?4096:8*1024*1024))throw Error('file');
    if(secret&&process.platform!=='win32'&&(before.mode&0o077))throw Error('permissions');
    const buf=Buffer.alloc(before.size);
    if(fs.readSync(fd,buf)!==before.size||fs.fstatSync(fd).mtimeMs!==before.mtimeMs)throw Error('unstable');
    return buf.toString('utf8');
  }finally{fs.closeSync(fd);}
}
function reduceWeb(report){
  // Keep the categories needed by the console. Drop arbitrary strings.
  report.reasons.fill('');
  report.limitations.fill('');
  function clean(c){
    c.id='';
    if(!['header-not-observed','attribute-not-observed'].includes(c.reason))c.reason='';
    delete c.remediation;
  }
  clean(report.http_probe);
  for(const p of report.pages)for(const c of p.checks)clean(c);
  return JSON.stringify(report);
}
function prepare(config,raw){
  const {client,domain,kind,key,origin}=config;
  const url=new URL(origin);
  if(url.origin!==origin||!(url.protocol==='https:'||
     (url.protocol==='http:'&&['127.0.0.1','[::1]','localhost'].includes(url.hostname)))||
     !/^[0-9a-f]{64}$/.test(key)||!/^[a-f0-9-]{36}$/.test(client)||typeof domain!=='string')throw Error('config');
  let observed;
  if(kind==='history'){
    raw=historyPoints(raw,Date.now()).map(p=>JSON.stringify({...p,t:new Date(p.t).toISOString()})).join('\n');
  }else if(kind==='assessment'){
    const envelope=JSON.parse(raw);
    observed=envelope.observed;
    summarize(JSON.stringify(envelope.report),domain,envelope.domain,observed,Date.now());
    raw=reduceWeb(envelope.report);
  }else throw Error('config');
  return {origin,key,body:JSON.stringify({client,domain,kind,raw,observed})};
}
async function publish({origin,key,body}){
  const res=await fetch(origin+'/api/ingest',{method:'POST',redirect:'error',signal:AbortSignal.timeout(20000),
    headers:{'X-Ops':'1','Authorization':'Bearer '+key,'Content-Type':'application/json'},body});
  if(!res.ok)throw Object.assign(Error('rejected'),{status:res.status});
  const data=await res.json();
  if(data.ok!==true)throw Error('unexpected');
  return data.changed;
}
async function main([command,configPath,file,stamp]){
  if(command==='wrap'){
    // wrap DOMAIN REPORT UTC_TIMESTAMP > envelope.json
    if(!stamp||!/(Z|[+-]\d\d:\d\d)$/.test(stamp))throw Error('timestamp');
    const observed=new Date(stamp).toISOString();
    const raw=readFile(file);
    summarize(raw,configPath,configPath,observed,Date.now());
    console.log(JSON.stringify({domain:configPath,observed,report:JSON.parse(raw)}));
    return;
  }
  if(!['once','watch'].includes(command)||!configPath||!file)throw Error('usage');
  let previous;
  do{
    try{
      const payload=prepare(JSON.parse(readFile(configPath,true)),readFile(file));
      const digest=createHash('sha256').update(JSON.stringify(payload)).digest('hex');
      if(digest!==previous){
        const changed=await publish(payload);
        previous=digest;
        console.log(new Date().toISOString(),changed?'Imported':'Already up to date');
      }
    }catch(e){
      if(command==='once')throw e;
      previous=undefined;
      reportError(e);
    }
    if(command==='watch')await sleep(60000);
  }while(command==='watch');
}
function reportError(e){
  const message=e.status?'Upload rejected · HTTP '+e.status:
    e.message==='permissions'?'Restrict the configuration permissions to 0600.':
    'Check the configuration, file, date and connection. See sdk/README.md.';
  console.error(new Date().toISOString(),message);
}
if(require.main===module)main(process.argv.slice(2)).catch(e=>{reportError(e);process.exitCode=1;});
module.exports={prepare,publish,readFile};
