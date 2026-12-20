'use strict';
// Accept only the v1 report contract. Never persist free text from a report.
const outcomes=['complete','incomplete','refused'];
const dispositions=['confirmed-vulnerability','misconfiguration','potential-risk',
  'informational','inconclusive','skipped','blocked'];
function requireValid(value){
  if(!value)throw Error('Invalid v1 assessment');
}
function shape(obj,required,optional=[]){
  requireValid(obj&&typeof obj==='object'&&!Array.isArray(obj)&&
    required.every(k=>Object.hasOwn(obj,k))&&
    Object.keys(obj).every(k=>required.includes(k)||optional.includes(k)));
}
const integer=(n,min=0)=>requireValid(Number.isSafeInteger(n)&&n>=min);
const strings=a=>requireValid(Array.isArray(a)&&a.every(s=>typeof s==='string'));
function summarize(raw,domain,confirmed,observed,now){
  requireValid(typeof confirmed==='string'&&confirmed.trim().toLowerCase()===domain);
  const t=Date.parse(observed);
  requireValid(typeof observed==='string'&&Number.isFinite(t)&&t<=now&&
    new Date(t).toISOString()===observed);
  const data=JSON.parse(raw);
  shape(data,['schema_version','outcome','reasons','limitations','requests','body_bytes','pages','limits','http_probe']);
  requireValid(data.schema_version===1&&outcomes.includes(data.outcome)&&Array.isArray(data.pages));
  strings(data.reasons);
  strings(data.limitations);
  integer(data.requests);
  integer(data.body_bytes);
  const limits=['depth','redirect_hops','pages','requests','header_bytes','body_bytes','timeout_ns'];
  shape(data.limits,limits);
  for(const key of limits)integer(data.limits[key],['depth','redirect_hops','body_bytes'].includes(key)?0:1);
  const counts=Object.fromEntries(dispositions.map(d=>[d,0]));
  let review=0, empty=0;
  function check(c){
    shape(c,['id','disposition','reason'],['cookie','remediation']);
    strings([c.id,c.reason]);
    if('cookie' in c)integer(c.cookie,1);
    if('remediation' in c)strings([c.remediation]);
    requireValid(dispositions.includes(c.disposition));
    counts[c.disposition]++;
    if(c.disposition==='informational'&&['header-not-observed','attribute-not-observed'].includes(c.reason))review++;
  }
  check(data.http_probe);
  const ordinals=new Set();
  for(const p of data.pages){
    shape(p,['ordinal','depth','checks'],['http_status']);
    integer(p.ordinal,1);
    requireValid(!ordinals.has(p.ordinal));
    ordinals.add(p.ordinal);
    integer(p.depth);
    if('http_status' in p){integer(p.http_status,100);requireValid(p.http_status<=999);}
    requireValid(Array.isArray(p.checks));
    if(!p.checks.length)empty++;
    for(const c of p.checks)check(c);
  }
  return {site:domain,t,outcome:data.outcome,requests:data.requests,pages:data.pages.length,
    counts,review,empty,limitations:data.limitations.length,reasons:data.reasons.length};
}
module.exports={summarize};
