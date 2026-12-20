'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {randomUUID,randomBytes}=require('node:crypto');
const sdk=require('./index');
const sample=require('./sample-v1.json');
const example={domain:'example.org',client:randomUUID(),origin:'https://receiver.example',key:randomBytes(32).toString('hex')};
const observed='2026-01-01T00:00:00.000Z';
const point={t:observed,critical:1,high:0,kev:0,fixable:1,accepted:0,checked:1,not_scanned:0,targets:{privatehost:[1,0]}};

test('v1 sender omits internal targets and credentials',()=>{
  assert.equal(sdk.apiVersion,1);
  const {body}=sdk.prepare({...example,kind:'history'},JSON.stringify(point));
  assert.ok(!body.includes(example.key));
  assert.doesNotMatch(body,/privatehost/);
  const payload=JSON.parse(body);
  assert.equal(payload.client,example.client);
  assert.equal(sdk.historyPoints(payload.raw,Date.now())[0].critical,1);
});
test('reduced assessment preserves counts without free text',()=>{
  const config={...example,kind:'assessment'};
  const envelope={domain:example.domain,observed,report:sample};
  const {body}=sdk.prepare(config,JSON.stringify(envelope));
  assert.doesNotMatch(body,/Review policy|certificate-verified|no-authenticated-content/);
  const parse=raw=>sdk.summarize(raw,config.domain,config.domain,observed,Date.now());
  const summary=parse(JSON.parse(body).raw);
  assert.deepEqual(summary,parse(JSON.stringify(sample)));
  assert.equal(summary.review,1);
  assert.equal(summary.counts.skipped,2);
  assert.throws(()=>sdk.prepare(config,JSON.stringify({...envelope,domain:'other.example'})));
  assert.throws(()=>parse(JSON.stringify({...sample,schema_version:2})));
});
test('invalid input and insecure remote transport are rejected',()=>{
  for(const origin of ['http://example.org','https://user@example.org','https://receiver.example/path'])
    assert.throws(()=>sdk.prepare({...example,kind:'history',origin},JSON.stringify(point)));
  assert.throws(()=>sdk.historyPoints('broken',Date.now()));
});
