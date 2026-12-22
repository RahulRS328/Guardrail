# Guardrail

**A local API security lab built with Astro, Node.js and SQLite.**

Guardrail shows how a change to an HTTP response affects a security check. It sends six requests to two configurations of a synthetic API, compares eight controls and saves the evidence behind every result.

![Guardrail run 5 showing all six Burp responses matched](docs/burp-validation.png)

## Verified Burp capture

On 22 December 2026, Burp Suite Community Edition 2026.3.3 recorded six GET requests to the local demo API. I exported the six history items as Base64-encoded Burp XML, imported the file through the analyst dashboard and reopened **run #5** to verify persistence.

| Route | Baseline | Hardened | Comparison |
| --- | --- | --- | --- |
| Account | 200 | 200 | Both matched |
| Private | 401 | 401 | Both matched |
| Missing | 404 | 404 | Both matched |

Guardrail compared each response with its own saved profile. All six status codes and 30 policy header checks matched, including expected absences. The comparison covers Cache-Control, Content-Security-Policy, Permissions-Policy, Referrer-Policy and X-Content-Type-Options. The 401 and 404 responses are expected for these fixtures.

A separate check decoded the XML and verified all six JSON bodies against the saved assessment and all six SHA-256 digests against the imported records. The automated regression test still uses synthetic XML. The original capture stays local.

[Download the three-page assessment](docs/assessment.pdf) · [View the live capture results](docs/burp-validation.png)

## Run the lab

Use Node.js 24 and npm. The server binds to the loopback interface and creates the first assessment on startup.

```sh
git clone https://github.com/RahulRS328/Guardrail.git
cd Guardrail
npm ci
npm run build
npm test
npm start
```

Open [127.0.0.1:4322](http://127.0.0.1:4322). The preview displays the initial synthetic assessment. To explore saved runs, choose **Sign in** and use a generated password from `.local/accounts.json`.

| Account | Access |
| --- | --- |
| Reviewer | Browse history, inspect controls and download PDF or JSON reports |
| Analyst | All reviewer actions, plus running checks and attaching Burp XML |

The server checks permissions on each request. Sessions expire after one hour or a restart. The local-only lab stores generated passwords in plaintext and assessment history in SQLite under the Git-ignored `.local/` directory. Keep this directory private.

## Investigate an account response

1. Sign in as **analyst** and select **Run checks**.
2. Search for `caching` and expand **Account caching**. The baseline allows a private cache to keep the response for 60 seconds. The hardened API sends `Cache-Control: no-store`.
3. Search for `A01` and open **Response data minimization**. The baseline includes an internal note. The hardened response contains only the display name and plan.
4. Download **PDF report** for a summary and remediation guidance, or **Export JSON** to inspect the full assessment. Select an earlier run in the header to review its evidence.

![Filtered account caching finding with the before and after HTTP headers](docs/evidence.png)

## What the results cover

| OWASP Top 10 (2025) | Lab controls | Baseline | Hardened |
| --- | --- | ---: | ---: |
| A01 · Broken Access Control | Account field selection and anonymous access | 1/2 | 2/2 |
| A02 · Security Misconfiguration | Content restrictions, MIME enforcement, referrer policy, caching and device permissions | 0/5 | 5/5 |
| A10 · Mishandling of Exceptional Conditions | Generic error response | 1/1 | 1/1 |

The [OWASP categories](https://owasp.org/Top10/2025/) provide context. The score measures only these eight fixture expectations. Exact header comparisons may reject equivalent policies. Document-level controls have limited effect on JSON, and the anonymous check covers one route. Priorities are illustrative.

## Compare Burp Suite evidence

The server makes its own requests. To capture the same traffic separately, open the local URLs below in Burp's browser.

| Resource | Baseline | Hardened |
| --- | --- | --- |
| Account | [/baseline/account](http://127.0.0.1:4322/baseline/account) | [/hardened/account](http://127.0.0.1:4322/hardened/account) |
| Private | [/baseline/private](http://127.0.0.1:4322/baseline/private) | [/hardened/private](http://127.0.0.1:4322/hardened/private) |
| Missing | [/baseline/missing](http://127.0.0.1:4322/baseline/missing) | [/hardened/missing](http://127.0.0.1:4322/hardened/missing) |

Save selected HTTP history items as Burp items XML with responses. Select **Import Burp XML** on a saved run. Each run accepts one file up to 5 MB. The importer compares status and five policy headers for the last matching GET per route. It stores a summary and a SHA-256 digest of decoded response text, excluding raw traffic. Download the PDF again to see differences alongside the original score.

The evidence register on page 3 lists the imported routes, comparison results and response digests.

## Code guide

| File | Responsibility |
| --- | --- |
| [src/pages/index.astro](src/pages/index.astro) | Dashboard, search, history and exports |
| [app.mjs](app.mjs) | Session handling, permissions and SQLite persistence |
| [lab.mjs](lab.mjs) | Local API profiles and eight control checks |
| [evidence.mjs](evidence.mjs) | XML parsing and response comparison |
| [pdf.mjs](pdf.mjs) | Three-page assessment report |
| [lab.test.mjs](lab.test.mjs) | Role boundaries, history, evidence matching and redaction |

Run `npm test` to exercise the server with an isolated in-memory database. After editing the dashboard, rebuild with `npm run build` and restart the server.
