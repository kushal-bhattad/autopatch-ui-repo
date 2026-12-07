# AutoPatch UI (demo)

Static, self-contained front-end for the AI-powered CVE remediation pipeline prototype.
Open `index.html` directly in a browser, or publish this repo with GitHub Pages
(Settings -> Pages -> Deploy from branch -> main / root) to get a shareable link.

Load one of the bundled sample tickets (`sample-ticket-*.json`) via the "Load sample
ticket" buttons, or paste/drop your own, to drive the demo:

- `sample-ticket-lodash.json` — Node.js / lodash, CVE-2020-8203
- `sample-ticket-pyyaml.json` — Python / PyYAML, CVE-2020-14343
- `sample-ticket-java4shell.json` — Java / OpenJDK, CVE-2026-114938 ("Java4Shell")

> Note on the Java4Shell ticket: CVE-2026-114938 was supplied as a demo finding and
> could not be verified against NVD or a vendor advisory. It's included purely to
> show the pipeline handling a Java/container-based target; treat the CVE details
> as illustrative, not a confirmed real-world vulnerability.

This is a UI-only simulation: all "clone / patch / PR / CI" steps shown are animated
client-side and do not call any real GitHub, Qualys, ServiceNow, or CI systems. See
the companion `order-service` (or `inventory-service` / `billing-api`) repo for the
real git history (vulnerable baseline + patched branch) this demo's PR step narrates.

## Run the prototype

From this repository:

```bash
npm start
```

The static UI is at `index.html`. Serve it with any static server and start the API on port `8787`.
For example:

```bash
python3 -m http.server 4173
npm start
```

Open `http://localhost:4173/index.html`. The API uses `GITHUB_TOKEN`, `AUTOPATCH_GITHUB_TOKEN`, or GitHub CLI (`gh auth login`) to create branches and pull requests in `kushal-bhattad/java-order-service` after the UI approval gate.

OSV and NVD checks are live HTTP lookups. Qualys, ServiceNow, and Aqua stages remain simulated demo integrations. `CVE-2026-114938` is explicitly unverified/demo-only unless it appears in an authoritative source.
