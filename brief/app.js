"use strict";
const el=id=>document.getElementById(id);
const day=86400000;
const date=t=>new Date(t).toISOString().slice(0,16).replace("T"," ")+" UTC";
const escapeText=value=>String(value).replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;");
const sample={site:"corner.example",observed:new Date().toISOString(),headers:{
  "Strict-Transport-Security":"max-age=31536000",
  "X-Content-Type-Options":"nosniff",
  "Referrer-Policy":"strict-origin-when-cross-origin"
}};
el("example").textContent=JSON.stringify(sample,null,2);
let publication=null;
let points=[],web=null,assessment=null,demo=false,version=0;
function reset(showDemo){
  version++;
  points=[]; web=null; assessment=null; demo=showDemo;
  for(const id of ["server","web","client","owner","due","note"]) el(id).value="";
  el("error").textContent="";
  if(demo){
    el("client").value="Corner Studio";
    el("owner").value="Infrastructure team";
    el("due").value=date(Date.now()+day).slice(0,10);
    web=webSnapshot(JSON.stringify(sample),Date.now());
    points=[22,21,23,20,19,17,18,14,12,11,12,10,9,7].map((high,i)=>({
      t:Date.now()-(13-i)*day,high,critical:Math.ceil(high/5),accepted:3,kev:1,fixable:6,checked:8,not_scanned:0
    }));
  }
  render();
}
function graph(){
  const data=points.slice(-30);
  if(data.length<2) return "";
  const peak=Math.max(1,...data.map(p=>p.critical+p.high));
  return '<div class="chart">'+data.map(p=>{
    const total=p.critical+p.high;
    return `<div class="bar" title="${date(p.t)} · ${total}" style="height:${100*total/peak}%"><i style="height:${100*p.critical/(total||1)}%"></i></div>`;
  }).join("")+`</div><div class="legend"><span>${date(data[0].t).slice(0,10)}</span><span>Last ${data.length} scans</span><span>${date(data.at(-1).t).slice(0,10)}</span></div>
  <p><small><span class="warn">● Critical</span> · <span class="ok">● High</span> · Coverage may vary.</small></p>`;
}
function assessmentCard(a){
  const c=a.counts;
  const outcome={complete:"Complete",incomplete:"Incomplete",refused:"Refused"}[a.outcome];
  const rows=[
    ["Confirmed vulnerabilities",c["confirmed-vulnerability"]],["Misconfigurations",c.misconfiguration],
    ["Potential risks",c["potential-risk"]],["Informational",c.informational],
    ["Inconclusive",c.inconclusive],["Blocked",c.blocked],["Skipped",c.skipped]
  ];
  return `<article><h2>Web Security Assessment</h2>
  <p><strong>${outcome}</strong> · ${escapeText(a.site)} · ${date(a.t)}</p>
  <small>Domain and date declared by the operator · Pages: ${a.pages} · Requests: ${a.requests}</small>
  <div class="row">${rows.map(([k,v])=>`<div>${k} <strong>${v}</strong></div>`).join("")}</div>
  <small>Counts per check, including the HTTP probe. Occurrences may repeat across pages.
  Headers or attributes not observed, among the informational: ${a.review}.
  For the reasons (${a.reasons}) and limitations (${a.limitations}) see the original report.</small></article>`;
}
function render(){
  const now=publication?.t??Date.now(), last=points.at(-1), client=escapeText(el("client").value.trim());
  const {title,issues,actions}=publication?.result??assess(points,web,now,assessment);
  el("print").disabled=el("save").disabled=!client || (!last && !web && !assessment);
  el("report").innerHTML=`
  <header><div><small>Agent Ops / ${demo?"Demo · simulated data":publication?"Published report":"Security summary"}</small>
  <h1>${title}</h1><p>${client||"Enter the client name"} · ${date(now)}</p></div>
  ${issues.map(s=>'<span class="tag">'+s+'</span>').join("")}</header>
  <div class="grid"><article><h2>Server and applications</h2>
  ${last?`<small>${date(last.t)} · Successful checks: ${last.checked??"n/a"}</small>
  <div class="metrics">${[["Critical",last.critical],["High",last.high],["KEV",last.kev],["Fixable",last.fixable]].map(([k,v])=>'<div><small>'+k+'</small><b>'+v+'</b></div>').join("")}</div>
  ${graph()}<small>Accepted risks excluded: ${last.accepted}. KEV and available fixes may overlap.</small>`:"Load history.jsonl from agent-ops."}</article>
  ${assessment&&!web?assessmentCard(assessment):`<article><h2>Page protection</h2>
  ${web?`<p>${web.site}<br><small>${date(web.t)}</small></p>
  ${web.checks.map(c=>`<div class="row"><span>${c.name}</span>${c.ok?'<strong class="ok">Detected</strong>':'<strong class="warn">To check</strong>'}</div>`).join("")}
  <small>For CSP only its presence is checked. The other checks look at basic values.</small>`:"Load the headers of an HTTPS page."}</article>`}</div>
  ${web&&assessment?assessmentCard(assessment):""}
  <article><h2>Action plan</h2>
  <p>${escapeText(el("note").value)}</p>
  <p><small>Contact: ${escapeText(el("owner").value)||"to be assigned"} · Next check: ${escapeText(el("due").value)||"to be set"}</small></p>
  ${actions.map(([owner,task])=>`<div class="row"><span>${task}</span><small>${owner}</small></div>`).join("")||"Repeat the checks at the next release."}</article>
  <footer>Confidential · Evidence supplied by the operator. KEV marks vulnerabilities exploited in cases documented by CISA. Being listed does not prove a compromise. This summary does not certify the security of the system.</footer>`;
}
for(const id of ["server","web"]) el(id).onchange=async e=>{
  const file=e.target.files[0];
  if(!file) return;
  if(demo) reset(false);
  const current=version;
  const input=el(id);
  input.disabled=true;
  if(id==="server") points=[]; else web=null;
  render();
  try{
    if(file.size>8*1024*1024) throw Error("File larger than 8 MiB.");
    const raw=await file.text();
    if(current!==version) return;
    if(id==="server") points=historyPoints(raw,Date.now());
    else web=webSnapshot(raw,Date.now());
    el("error").textContent="";
  }catch(err){
    if(current!==version) return;
    el("error").textContent=err instanceof SyntaxError || err instanceof TypeError ? "Invalid JSON format." : err.message;
    input.value="";
  }finally{input.disabled=false;render();}
};
for(const id of ["client","owner","due","note"]){
  el(id).oninput=()=>{
    if(demo){
      const value=el(id).value;
      reset(false);
      el(id).value=value;
    }
    render();
  };
}
el("clear").onclick=()=>reset(false);
el("demo").onclick=()=>reset(true);
el("print").onclick=()=>{render();window.print();};
el("save").onclick=()=>{
  render();
  const html='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'"><title>Agent Ops · Brief</title>'+
    document.querySelector("style").outerHTML+"<main>"+el("report").innerHTML+"</main></html>";
  const link=document.createElement("a");
  link.href=URL.createObjectURL(new Blob([html],{type:"text/html"}));
  link.download="agent-ops-"+(demo?"demo-":"")+date(publication?.t??Date.now()).slice(0,10)+".html";
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);
};
reset(!document.getElementById("clear").hidden);
