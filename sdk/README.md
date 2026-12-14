# Agent Ops integration SDK v1

Node.js 24 LTS, CommonJS, no third-party runtime dependencies. Use this directory
together with the sibling brief directory from the same commit. Run the tests
from the repository root with `node sdk/test.js`. All examples use synthetic data.
This SDK reads existing report artifacts. It never visits the assessed site.

## Local API

```js
const sdk = require('./sdk');
const raw = JSON.stringify(require('./sdk/sample-v1.json'));
const observed = '2026-01-01T00:00:00.000Z';
const assessment = sdk.summarize(raw, 'shop.example', 'shop.example', observed, Date.now());
console.log(sdk.assess([], null, Date.now(), assessment));
```

- `apiVersion` is 1. Pin a commit when using the SDK from another repository.
- `historyPoints(jsonl, now)` parses up to 400 scan summaries and removes target names.
- `webSnapshot(json, now)` reduces a Brief HTTPS snapshot to its four checks.
- `summarize(json, expectedDomain, confirmedDomain, observed, now)` validates a v1 assessment. The operator supplies the domain and ISO UTC timestamp with milliseconds. The source does not attest either value.
- `assess(points, snapshot, now, assessment)` produces the Italian summary. Use null for an absent web input. Pass epoch milliseconds as now.
- `prepare(config, raw)` builds a reduced upload. Its return value contains a credential. Never log it. Only `await publish(prepared)` sends the data. A true result means the receiver updated its record.

## Outbound client

The receiver issues a private configuration containing origin (HTTPS origin with no trailing slash), client (UUID), domain, kind (history or assessment), and key (64 lowercase hexadecimal characters). Keep it outside version control with permissions 0600. Verify the destination before use. Local HTTP is limited to loopback.

```sh
node sdk/sync.js once history.sync.json history.jsonl
node sdk/sync.js watch history.sync.json history.jsonl
node sdk/sync.js wrap shop.example sdk/sample-v1.json 2026-01-01T00:00:00Z > envelope.json
node sdk/sync.js once assessment.sync.json envelope.json
```

Use the original observation time. wrap creates a sensitive local envelope with domain, observed and report. watch checks for changed data every minute. Use atomic replacement for inputs. The 8 MiB limit applies per file.

## Receiver contract

POST /api/ingest with Content-Type application/json, X-Ops 1 and Authorization Bearer followed by the key. JSON fields are client, domain, kind, raw (a string of reduced JSONL or reduced assessment JSON) and observed (assessment only). The key must be restricted to one client and kind. Validate inputs independently, never log request bodies or authorization headers and reject redirects. Return HTTP 200 with `{"ok":true,"changed":true}` for updates or changed false for duplicates. Reject malformed, conflicting or stale data without overwriting existing results.
