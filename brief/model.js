"use strict";
function timeOf(value, now) {
  const ms = Date.parse(value);
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(value) ||
      !Number.isFinite(ms) || new Date(ms).toISOString().slice(0,19)!==value.slice(0,19) || ms>now+300000)
    throw Error("Data UTC non valida o futura.");
  return ms;
}
function historyPoints(raw, now) {
  const points = new Map();
  const lines = raw.trim().split(/\r?\n/);
  if (lines.length > 400) throw Error("Massimo 400 scansioni.");
  for (const line of lines) {
    const row = JSON.parse(line);
    const t = timeOf(row.t, now);
    const point = {t};
    for (const key of ["critical","high","kev","accepted","fixable","not_scanned","checked"]) {
      if (key==="checked" && !(key in row)) continue;
      if (!Number.isSafeInteger(row[key]) || row[key]<0 || row[key]>1e9)
        throw Error("Contatore mancante o non valido: "+key);
      point[key] = row[key];
    }
    points.set(t,point);
  }
  return [...points.values()].sort((a,b)=>a.t-b.t);
}
function webSnapshot(raw, now) {
  const {site,observed,headers} = JSON.parse(raw);
  if(typeof site!=="string" || site.length>253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(site)
     || !headers || typeof headers!=="object" || Array.isArray(headers))
    throw Error("Verifica dominio e intestazioni della pagina.");
  const h=new Map();
  for(const [name,value] of Object.entries(headers)){
    const k=name.toLowerCase();
    if(typeof value!=="string" || h.has(k)) throw Error("Intestazione duplicata o non valida.");
    h.set(k,value.trim());
  }
  const checks=[
    ["Strict-Transport-Security", /(?:^|;)\s*max-age\s*=\s*0*[1-9]\d*\s*(?:;|$)/i, "Verificare HTTPS e impostare una durata HSTS positiva."],
    ["Content-Security-Policy", /.+/, "Definire le origini consentite e provare la policy in modalità report-only prima di applicarla."],
    ["X-Content-Type-Options", /^nosniff$/i, "Verificare i tipi MIME e impostare nosniff."],
    ["Referrer-Policy", /^(no-referrer|same-origin|strict-origin|strict-origin-when-cross-origin)$/i, "Valutare strict-origin-when-cross-origin per limitare i dati inviati ad altri siti."]
  ].map(([name,re,action])=>({name,action,ok:re.test(h.get(name.toLowerCase())||"")}));
  return {site,t:timeOf(observed,now),checks};
}
function assess(points, web, now, assessment=null) {
  const last=points.at(-1), issues=[], actions=[];
  if(!last) issues.push("Scansioni server assenti");
  else {
    if(now-last.t>48*3600000) issues.push("Scansione server oltre 48 ore");
    if(last.not_scanned) issues.push(last.not_scanned===1?"1 controllo server non completato":last.not_scanned+" controlli server non completati");
    if(!last.checked) issues.push("Copertura server non confermata");
    if(last.kev) actions.push(["Sistemi","Verificare subito l’esposizione alle vulnerabilità del catalogo CISA KEV e applicare le mitigazioni del fornitore."]);
    if(last.critical || last.fixable) actions.push(["Sistemi","Consultare «Fix first» in ops html, pianificare gli aggiornamenti e ripetere la scansione dopo il rilascio."]);
    if(last.high+last.critical>last.fixable) actions.push(["Sistemi","Valutare le segnalazioni senza correzione disponibile e documentare le misure temporanee."]);
    if(last.accepted) actions.push(["Responsabile IT","Rivedere motivazioni e scadenze dei rischi accettati."]);
  }
  if(!web && !assessment) issues.push("Pagina web non valutata");
  else if(web) {
    if(now-web.t>7*86400000) issues.push("Evidenza web oltre 7 giorni");
    for(const c of web.checks) if(!c.ok) actions.push(["Web",c.action]);
  }
  if(assessment){
    const c=assessment.counts;
    if(assessment.outcome!=="complete")issues.push(assessment.outcome==="refused"?"Valutazione web rifiutata":"Valutazione web incompleta");
    if(now-assessment.t>7*86400000)issues.push("Valutazione web oltre 7 giorni");
    if(!assessment.pages||assessment.empty||c.inconclusive||c.blocked)
      issues.push("Copertura web parziale");
    if(c["confirmed-vulnerability"])actions.unshift(["Web","Esaminare con priorità le segnalazioni confermate nel report originale e concordare gli interventi."]);
    if(c.misconfiguration||c["potential-risk"])actions.push(["Web","Rivedere con il referente le configurazioni e i rischi potenziali indicati nel report originale."]);
    if(assessment.review)actions.push(["Web","Valutare le intestazioni o gli attributi dei cookie non osservati nel contesto delle singole pagine."]);
  }
  if(issues.length) actions.unshift(["Operazioni","Aggiornare le evidenze mancanti o parziali prima di valutare i progressi."]);
  const title=last?.kev || last?.critical || assessment?.counts["confirmed-vulnerability"] ? "Intervento prioritario" : issues.length ? "Verifica incompleta" :
    actions.length ? "Azioni da pianificare" : "Nessuna azione emersa";
  return {title,issues,actions};
}
if(typeof module!=="undefined") module.exports={historyPoints,webSnapshot,assess};
