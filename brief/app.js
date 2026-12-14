"use strict";
const el=id=>document.getElementById(id);
const day=86400000;
const date=t=>new Date(t).toISOString().slice(0,16).replace("T"," ")+" UTC";
const escapeText=value=>String(value).replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;");
const sample={site:"bottega.example",observed:new Date().toISOString(),headers:{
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
    el("client").value="Bottega Studio";
    el("owner").value="Team infrastruttura";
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
  }).join("")+`</div><div class="legend"><span>${date(data[0].t).slice(0,10)}</span><span>Ultime ${data.length} scansioni</span><span>${date(data.at(-1).t).slice(0,10)}</span></div>
  <p><small><span class="warn">● Critiche</span> · <span class="ok">● Alte</span> · La copertura può variare.</small></p>`;
}
function assessmentCard(a){
  const c=a.counts;
  const outcome={complete:"Completata",incomplete:"Incompleta",refused:"Rifiutata"}[a.outcome];
  const rows=[
    ["Vulnerabilità confermate",c["confirmed-vulnerability"]],["Configurazioni errate",c.misconfiguration],
    ["Rischi potenziali",c["potential-risk"]],["Informativi",c.informational],
    ["Non conclusivi",c.inconclusive],["Bloccati",c.blocked],["Saltati",c.skipped]
  ];
  return `<article><h2>Web Security Assessment</h2>
  <p><strong>${outcome}</strong> · ${escapeText(a.site)} · ${date(a.t)}</p>
  <small>Dominio e data dichiarati dall’operatore · Pagine: ${a.pages} · Richieste: ${a.requests}</small>
  <div class="row">${rows.map(([k,v])=>`<div>${k} <strong>${v}</strong></div>`).join("")}</div>
  <small>Conteggi per controllo, inclusa la verifica HTTP. Le occorrenze possono ripetersi tra pagine.
  Intestazioni o attributi non osservati tra gli informativi: ${a.review}.
  Per motivazioni (${a.reasons}) e limiti (${a.limitations}) consulta il report originale.</small></article>`;
}
function render(){
  const now=publication?.t??Date.now(), last=points.at(-1), client=escapeText(el("client").value.trim());
  const {title,issues,actions}=publication?.result??assess(points,web,now,assessment);
  el("print").disabled=el("save").disabled=!client || (!last && !web && !assessment);
  el("report").innerHTML=`
  <header><div><small>Agent Ops / ${demo?"Demo · dati simulati":publication?"Report pubblicato":"Riepilogo sicurezza"}</small>
  <h1>${title}</h1><p>${client||"Inserisci il nome del cliente"} · ${date(now)}</p></div>
  ${issues.map(s=>'<span class="tag">'+s+'</span>').join("")}</header>
  <div class="grid"><article><h2>Server e applicazioni</h2>
  ${last?`<small>${date(last.t)} · Controlli riusciti: ${last.checked??"n.d."}</small>
  <div class="metrics">${[["Critiche",last.critical],["Alte",last.high],["KEV",last.kev],["Con fix",last.fixable]].map(([k,v])=>'<div><small>'+k+'</small><b>'+v+'</b></div>').join("")}</div>
  ${graph()}<small>Rischi accettati esclusi: ${last.accepted}. KEV e correzioni disponibili possono sovrapporsi.</small>`:"Carica history.jsonl da agent-ops."}</article>
  ${assessment&&!web?assessmentCard(assessment):`<article><h2>Protezione della pagina</h2>
  ${web?`<p>${web.site}<br><small>${date(web.t)}</small></p>
  ${web.checks.map(c=>`<div class="row"><span>${c.name}</span>${c.ok?'<strong class="ok">Rilevata</strong>':'<strong class="warn">Da verificare</strong>'}</div>`).join("")}
  <small>Per CSP si verifica solo la presenza. Gli altri controlli valutano valori di base.</small>`:"Carica le intestazioni di una pagina HTTPS."}</article>`}</div>
  ${web&&assessment?assessmentCard(assessment):""}
  <article><h2>Piano di intervento</h2>
  <p>${escapeText(el("note").value)}</p>
  <p><small>Referente: ${escapeText(el("owner").value)||"da assegnare"} · Prossima verifica: ${escapeText(el("due").value)||"da definire"}</small></p>
  ${actions.map(([owner,task])=>`<div class="row"><span>${task}</span><small>${owner}</small></div>`).join("")||"Ripetere i controlli al prossimo rilascio."}</article>
  <footer>Uso riservato · Evidenze fornite dall’operatore. KEV indica vulnerabilità sfruttate in casi documentati da CISA. La presenza in elenco non dimostra una compromissione. Il riepilogo non certifica la sicurezza del sistema.</footer>`;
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
    if(file.size>8*1024*1024) throw Error("File oltre 8 MiB.");
    const raw=await file.text();
    if(current!==version) return;
    if(id==="server") points=historyPoints(raw,Date.now());
    else web=webSnapshot(raw,Date.now());
    el("error").textContent="";
  }catch(err){
    if(current!==version) return;
    el("error").textContent=err instanceof SyntaxError || err instanceof TypeError ? "Formato JSON non valido." : err.message;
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
  const html='<!doctype html><html lang="it"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'"><title>Agent Ops · Brief</title>'+
    document.querySelector("style").outerHTML+"<main>"+el("report").innerHTML+"</main></html>";
  const link=document.createElement("a");
  link.href=URL.createObjectURL(new Blob([html],{type:"text/html"}));
  link.download="agent-ops-"+(demo?"demo-":"")+date(publication?.t??Date.now()).slice(0,10)+".html";
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);
};
reset(!document.getElementById("clear").hidden);
