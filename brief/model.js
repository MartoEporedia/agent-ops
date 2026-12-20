"use strict";
function timeOf(value, now) {
  const ms = Date.parse(value);
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(value) ||
      !Number.isFinite(ms) || new Date(ms).toISOString().slice(0,19)!==value.slice(0,19) || ms>now+300000)
    throw Error("Invalid or future UTC date.");
  return ms;
}
function historyPoints(raw, now) {
  const points = new Map();
  const lines = raw.trim().split(/\r?\n/);
  if (lines.length > 400) throw Error("At most 400 scans.");
  for (const line of lines) {
    const row = JSON.parse(line);
    const t = timeOf(row.t, now);
    const point = {t};
    for (const key of ["critical","high","kev","accepted","fixable","not_scanned","checked"]) {
      if (key==="checked" && !(key in row)) continue;
      if (!Number.isSafeInteger(row[key]) || row[key]<0 || row[key]>1e9)
        throw Error("Missing or invalid counter: "+key);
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
    throw Error("Check the domain and the page headers.");
  const h=new Map();
  for(const [name,value] of Object.entries(headers)){
    const k=name.toLowerCase();
    if(typeof value!=="string" || h.has(k)) throw Error("Duplicate or invalid header.");
    h.set(k,value.trim());
  }
  const checks=[
    ["Strict-Transport-Security", /(?:^|;)\s*max-age\s*=\s*0*[1-9]\d*\s*(?:;|$)/i, "Check HTTPS and set a positive HSTS duration."],
    ["Content-Security-Policy", /.+/, "Define the allowed origins and try the policy in report-only mode before enforcing it."],
    ["X-Content-Type-Options", /^nosniff$/i, "Check the MIME types and set nosniff."],
    ["Referrer-Policy", /^(no-referrer|same-origin|strict-origin|strict-origin-when-cross-origin)$/i, "Consider strict-origin-when-cross-origin to limit the data sent to other sites."]
  ].map(([name,re,action])=>({name,action,ok:re.test(h.get(name.toLowerCase())||"")}));
  return {site,t:timeOf(observed,now),checks};
}
function assess(points, web, now, assessment=null) {
  const last=points.at(-1), issues=[], actions=[];
  if(!last) issues.push("No server scans");
  else {
    if(now-last.t>48*3600000) issues.push("Server scan older than 48 hours");
    if(last.not_scanned) issues.push(last.not_scanned===1?"1 server check not completed":last.not_scanned+" server checks not completed");
    if(!last.checked) issues.push("Server coverage not confirmed");
    if(last.kev) actions.push(["Systems","Check exposure to the vulnerabilities in the CISA KEV catalog now and apply the vendor mitigations."]);
    if(last.critical || last.fixable) actions.push(["Systems","See “Fix first” in ops html, plan the updates and scan again after the release."]);
    if(last.high+last.critical>last.fixable) actions.push(["Systems","Assess the findings that have no fix yet and document the temporary measures."]);
    if(last.accepted) actions.push(["IT manager","Review the reasons and expiry dates of the accepted risks."]);
  }
  if(!web && !assessment) issues.push("Web page not assessed");
  else if(web) {
    if(now-web.t>7*86400000) issues.push("Web evidence older than 7 days");
    for(const c of web.checks) if(!c.ok) actions.push(["Web",c.action]);
  }
  if(assessment){
    const c=assessment.counts;
    if(assessment.outcome!=="complete")issues.push(assessment.outcome==="refused"?"Web assessment refused":"Web assessment incomplete");
    if(now-assessment.t>7*86400000)issues.push("Web assessment older than 7 days");
    if(!assessment.pages||assessment.empty||c.inconclusive||c.blocked)
      issues.push("Partial web coverage");
    if(c["confirmed-vulnerability"])actions.unshift(["Web","Examine the confirmed findings in the original report first and agree on the fixes."]);
    if(c.misconfiguration||c["potential-risk"])actions.push(["Web","Review with the contact the misconfigurations and potential risks listed in the original report."]);
    if(assessment.review)actions.push(["Web","Assess the headers or cookie attributes that were not observed in the context of each page."]);
  }
  if(issues.length) actions.unshift(["Operations","Update the missing or partial evidence before judging progress."]);
  const title=last?.kev || last?.critical || assessment?.counts["confirmed-vulnerability"] ? "Priority action needed" : issues.length ? "Incomplete check" :
    actions.length ? "Actions to plan" : "No action identified";
  return {title,issues,actions};
}
if(typeof module!=="undefined") module.exports={historyPoints,webSnapshot,assess};
