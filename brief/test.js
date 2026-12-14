const test=require("node:test");
const assert=require("node:assert/strict");
const vm=require("node:vm");
const fs=require("node:fs");
const {historyPoints,webSnapshot,assess}=require("./model");
const now=Date.now();
const iso=new Date(now).toISOString();
const point={t:iso,critical:0,high:0,kev:0,fixable:0,accepted:0,checked:1,not_scanned:0,targets:{privatehost:[0,0]}};
const snapshot={site:"shop.example",observed:iso,headers:{"x-content-type-options":"nosniff","referrer-policy":"same-origin","strict-transport-security":"max-age=123","Content-Security-Policy":"default-src 'self'","set-cookie":"secret"}};
const server=(overrides={})=>historyPoints(JSON.stringify({...point,...overrides}),now);
const web=webSnapshot(JSON.stringify(snapshot),now);
test("Valid inputs omit private data",()=>{
  assert.equal(assess(server(),web,now).title,"Nessuna azione emersa");
  assert.doesNotMatch(JSON.stringify([server(),web]),/privatehost|secret/);
});
test("Missing, old and partial inputs stay visible",()=>{
  for(const rows of [[],server({checked:undefined}),server({checked:0}),server({not_scanned:1})])
    assert.equal(assess(rows,web,now).title,"Verifica incompleta");
  assert.equal(assess(server(),web,now+8*86400000).issues.length,2);
  assert.equal(assess(server({critical:2}),null,now).title,"Intervento prioritario");
});
test("Malformed dumps are rejected",()=>{
  for(const diff of [{high:-1},{t:"2026-02-31T00:00:00Z"},{t:"2099-01-01T00:00:00Z"},{critical:"0"}])
    assert.throws(()=>server(diff));
  assert.throws(()=>webSnapshot(JSON.stringify({...snapshot,site:"<img>"}),now));
  assert.throws(()=>historyPoints("{}",now));
});
test("Ordering, same timestamp replacement and policy checks",()=>{
  const rows=historyPoints([point,{...point,t:new Date(now-100000).toISOString()},{...point,high:4}].map(x=>JSON.stringify(x)).join("\n"),now);
  assert.deepEqual(rows.map(p=>p.high),[0,4]);
  const bad=webSnapshot(JSON.stringify({...snapshot,headers:{"strict-transport-security":"max-age=0"}}),now);
  assert.equal(assess(rows,bad,now).actions.length,5);
});
test("Demo, import, static export and reset",async ()=>{
  const elements={}, get=id=>elements[id]??={value:""};
  let blob;
  const ctx=vm.createContext({document:{getElementById:get,querySelector:()=>({outerHTML:"<style></style>"}),createElement:()=>({click(){}})},Blob,URL:{createObjectURL:b=>{blob=b}},setTimeout(){}});
  for(const file of ["model","app"]) vm.runInContext(fs.readFileSync(__dirname+"/"+file+".js","utf8"),ctx);
  assert.match(get("report").innerHTML,/simulati/);
  const load=(id,data)=>get(id).onchange({target:{files:[{text:async()=>JSON.stringify(data)}]}});
  await load("server",point);
  await load("web",snapshot);
  get("note").value="<script>untrusted</script>";
  get("client").value="<img onerror=alert()>";
  get("client").oninput();
  assert.equal(get("save").disabled,false);
  get("save").onclick();
  const output=await blob.text();
  assert.match(output,/shop.example/);
  assert.doesNotMatch(output,/privatehost|secret|<img|<script|Bottega|simulati/);
  get("clear").onclick();
  assert.doesNotMatch(get("report").innerHTML,/shop.example/);
  assert.equal(get("save").disabled,true);
});
