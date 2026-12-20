# Agent Ops Brief · pilot guide

For agencies that run sites on Linux and Docker. An operator prepares one summary per client, discusses the priorities and sets the next check. The package works without accounts, databases, telemetry or external services.

## First try

Open agent-ops-brief.html in a modern browser with JavaScript. The first screen shows a simulated case. Try **Export HTML** for the static report, or **Print / PDF** in A4 without the browser's headers. If the company browser blocks local files, use an authorized internal distribution environment.

To rebuild the file from source, run `make brief` from the repository root with Node.js 22+ and make. The result is in build/. To update the coverage counter too, build the Go component of the repository and follow the agent-ops release, signing and installation procedures. The pilot package installs nothing on the server.

## Procedure for each client

1. Confirm the written authorization, server, HTTPS page, person in charge and delivery method. Use a separate working environment per client. Press **New client**.
2. Enter the name to print. Import an authorized copy of history.jsonl from the agent-ops reports directory (normally /var/lib/ops/reports). A line of `ops scan-summary` works too. At most 400 lines and 8 MiB. The original file may include internal names and stays confidential.
3. For an HTTPS HTML page, use a JSON file with the headers of the final response already observed, without cookies or identifiers. Replace the example data with the real data. Use the UTC date of the observation. Include all four headers if present. Leave out the missing ones.

```json
{
  "site": "shop.example",
  "observed": "2026-01-15T10:00:00Z",
  "headers": {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff"
  }
}
```

4. Compare the totals with the technical report `ops html`. Check by hand that both files belong to the client. The format does not attest where they come from. Enter the contact, due date and agreed action. These fields appear in the report, so avoid sensitive data.
5. Deliver only the PDF or the static HTML, through the agreed channel. The document contains name, domain, notes, dates and metrics. Check it before sending. Keep evidence and reports as agreed, and close the page after each client.
6. On the due date, import new evidence and compare only observations with the same scope. Record the exceptions still open.

## Interpretation

The bars show up to 30 scans in time order. For identical times the last line wins. The counts follow the rules of the technical report, including grouping and exclusions. KEV has priority even with partial coverage. A successful check may also be the listing of a registry. The number of checks does not measure the percentage of systems covered.

Server data older than 48 hours, web data older than 7 days, failed scans and history from before the checked field produce warnings. These are the pilot's operating thresholds. Also check that the Trivy and KEV databases on the server are up to date. The app does not check the original content of the scans.

The web check considers a positive HSTS duration, the presence of CSP, nosniff and a limited list of Referrer-Policy values. It does not assess the effectiveness of the CSP, certificates, authentication, other paths or application logic. It makes no requests to the site. The conclusions need a technical review.
