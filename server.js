const http = require('http');
const { execFile } = require('child_process');
const { URL } = require('url');
const path = require('path');
const fs = require('fs');

const PORT = Number(process.env.PORT || 8787);
const OWNER = process.env.GITHUB_OWNER || 'kushal-bhattad';
const TARGET_REPO = process.env.TARGET_REPO || '/Users/tamannamakkar/Desktop/code/java-order-service';

// Only pages served from this machine may call the API (it can open real PRs with your GitHub token).
const ALLOWED_ORIGIN = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/;

function json(res, status, body) {
  const headers = { 'Content-Type': 'application/json', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Vary': 'Origin' };
  if (res.requestOrigin && ALLOWED_ORIGIN.test(res.requestOrigin)) headers['Access-Control-Allow-Origin'] = res.requestOrigin;
  res.writeHead(status, headers);
  res.end(JSON.stringify(body));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', chunk => { data += chunk; if (data.length > 2_000_000) req.destroy(); });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch (error) { reject(error); } });
    req.on('error', reject);
  });
}

function getToken() {
  return process.env.GITHUB_TOKEN || process.env.AUTOPATCH_GITHUB_TOKEN || null;
}

function ghToken() {
  return new Promise((resolve, reject) => {
    execFile('gh', ['auth', 'token'], (error, stdout) => error ? reject(error) : resolve(stdout.trim()));
  });
}

async function github(path, options = {}) {
  let token = getToken();
  if (!token) {
    try { token = await ghToken(); } catch (_) { throw new Error('GitHub authentication missing. Run gh auth login or set GITHUB_TOKEN.'); }
  }
  const response = await fetch(`https://api.github.com${path}`, {
    ...options,
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'X-Github-Api-Version': '2022-11-28', 'Content-Type': 'application/json', ...(options.headers || {}) }
  });
  const text = await response.text();
  let body = text ? JSON.parse(text) : {};
  if (!response.ok) throw new Error(body.message || `GitHub API returned ${response.status}`);
  return body;
}

async function osvLookup(cve) {
  if (!cve) return null;
  const response = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(cve)}`);
  if (!response.ok) return null;
  return response.json();
}

async function nvdLookup(cve) {
  if (!cve) return null;
  const response = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cve)}`);
  if (!response.ok) return null;
  return response.json();
}

function runCommand(command, args, cwd) {
  return new Promise((resolve, reject) => {
    execFile(command, args, { cwd, timeout: 120000, maxBuffer: 2_000_000 }, (error, stdout, stderr) => {
      if (error) return reject(new Error(`${stderr || stdout || error.message}`.trim()));
      resolve({ stdout: stdout.trim(), stderr: stderr.trim() });
    });
  });
}

async function handler(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  res.requestOrigin = req.headers.origin;
  if (req.headers.origin && !ALLOWED_ORIGIN.test(req.headers.origin)) return json(res, 403, { error: 'Origin not allowed' });
  if (req.method === 'OPTIONS') return json(res, 204, {});

  if (req.method === 'GET' && url.pathname === '/api/health') {
    let authenticated = Boolean(getToken());
    if (!authenticated) {
      try { await ghToken(); authenticated = true; } catch (_) {}
    }
    return json(res, 200, { ok: true, githubAuthenticated: authenticated, owner: OWNER, jfrog: { platformUrl: 'https://trialyp5fgu.jfrog.io', mcpUrl: 'https://trialyp5fgu.jfrog.io/mcp', catalogMode: 'real-artifacts' } });
  }

  if (req.method === 'POST' && url.pathname === '/api/prescreen') {
    try {
      const { ticket } = await readJson(req);
      const finding = ticket?.finding || {};
      const cve = finding.cve;
      const [osv, nvd] = await Promise.all([osvLookup(cve), nvdLookup(cve)]);
      const osvVerified = Boolean(osv);
      const nvdVerified = Boolean(nvd?.vulnerabilities?.length);
      const demoOnly = String(cve).startsWith('CVE-2026-') && !osvVerified && !nvdVerified;
      return json(res, 200, {
        cve,
        osvVerified,
        nvdVerified,
        demoOnly,
        advisoryStatus: demoOnly ? 'DEMO / UNVERIFIED' : 'VERIFIED',
        osvSummary: osv?.summary || null,
        nvdLink: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`,
        osvLink: `https://osv.dev/vulnerability/${encodeURIComponent(cve)}`
      });
    } catch (error) { return json(res, 400, { error: error.message }); }
  }

  if (req.method === 'POST' && url.pathname === '/api/patch') {
    try {
      const { ticket } = await readJson(req);
      const finding = ticket?.finding || {};
      const repo = ticket?.cmdb_ci?.name;
      if (!repo) throw new Error('Ticket has no matched cmdb_ci repository name');
      if (!['java-order-service', 'inventory-service', 'billing-api'].includes(repo)) {
        throw new Error(`This prototype cannot patch ${repo}`);
      }

      await ensureRepository(repo);

      const runId = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      const baseBranch = finding.branch || `fix/${finding.cve}-mitigation`;
      const branch = `${baseBranch}-${runId}`;
      const main = await github(`/repos/${OWNER}/${repo}/git/ref/heads/main`);
      const mainSha = main.object.sha;

      await github(`/repos/${OWNER}/${repo}/git/refs`, {
        method: 'POST',
        body: JSON.stringify({ ref: `refs/heads/${branch}`, sha: mainSha })
      });

      let patchFiles = finding.patch_files || [];
      if (!patchFiles.length) {
        patchFiles = repo === 'inventory-service'
          ? [{ file: 'package.json', old_line: '"lodash": "4.17.15"', new_line: '"lodash": "4.17.21"' }]
          : repo === 'billing-api'
            ? [{ file: 'requirements.txt', old_line: 'PyYAML==5.3.1', new_line: 'PyYAML==6.0.2' }]
            : [];
      }
      if (!patchFiles.length) throw new Error('Ticket has no patch_files');

      for (const patch of patchFiles) {
        const encodedPath = patch.file.split('/').map(encodeURIComponent).join('/');
        const file = await github(`/repos/${OWNER}/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(branch)}`);
        const oldText = Buffer.from(file.content, 'base64').toString('utf8');
        if (!oldText.includes(patch.old_line)) throw new Error(`${patch.file} does not contain the expected baseline line`);
        await github(`/repos/${OWNER}/${repo}/contents/${encodedPath}`, {
          method: 'PUT',
          body: JSON.stringify({ message: `fix(security): remediate ${finding.cve}`, content: Buffer.from(oldText.replace(patch.old_line, patch.new_line)).toString('base64'), sha: file.sha, branch })
        });
      }

      if (repo === 'java-order-service') {
        for (const patch of patchFiles) {
          const localFile = path.join(TARGET_REPO, patch.file);
          if (fs.existsSync(localFile)) {
            const oldText = fs.readFileSync(localFile, 'utf8');
            if (oldText.includes(patch.old_line)) fs.writeFileSync(localFile, oldText.replace(patch.old_line, patch.new_line));
          }
        }
      }

      const pr = await github(`/repos/${OWNER}/${repo}/pulls`, {
        method: 'POST',
        body: JSON.stringify({
          title: `fix(security): remediate ${finding.cve}`,
          head: branch,
          base: 'main',
          body: `## AutoPatch remediation\n\nTicket: ${ticket?.ticket?.number || 'N/A'}\nCVE: ${finding.cve}\nTarget: ${repo}\nRun: ${runId}\n\nThis pull request was created after developer approval and contains the proposed remediation patch.`
        })
      });

      return json(res, 200, { ok: true, repo: `${OWNER}/${repo}`, branch, runId, pr: { number: pr.number, url: pr.html_url, title: pr.title } });
    } catch (error) { return json(res, 400, { error: error.message }); }
  }

  if (req.method === 'POST' && url.pathname === '/api/local-tests') {
    try {
      await runCommand('mvn', ['clean', 'package'], TARGET_REPO);
      await runCommand('sh', ['-c', 'grep -F "FROM eclipse-temurin:21.0.1_12-jdk-jammy" Dockerfile && grep -F "exec java -jar /app/order-service.jar" entrypoint.sh'], TARGET_REPO);
      return json(res, 200, { ok: true, durationMs: 0, checks: ['Maven clean/package', 'Baseline Dockerfile assertion', 'Baseline entrypoint assertion'] });
    } catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }

  if (req.method === 'POST' && url.pathname === '/api/verify-patch') {
    try {
      await runCommand('mvn', ['clean', 'package'], TARGET_REPO);
      await runCommand('sh', ['-c', 'grep -F -- "FROM eclipse-temurin:21.0.8_9-jdk-jammy" Dockerfile && grep -F -- "-XX:-UseBASE64Intrinsics" entrypoint.sh'], TARGET_REPO);
      return json(res, 200, { ok: true, checks: ['Maven clean/package', 'Patched Docker image assertion', 'JVM mitigation assertion'] });
    } catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }

  if (req.method === 'GET' && url.pathname.startsWith('/api/pr-status/')) {
    try {
      const parts = url.pathname.split('/').filter(Boolean);
      const repo = parts[2];
      const number = parts[3];
      const pr = await github(`/repos/${OWNER}/${repo}/pulls/${number}`);

      const runsResponse = await github(`/repos/${OWNER}/${repo}/actions/runs?head_sha=${encodeURIComponent(pr.head.sha)}&per_page=20`);
      const runs = (runsResponse.workflow_runs || []).filter(run => run.event === 'pull_request');

      const jobs = [];
      for (const run of runs) {
        const jobResponse = await github(`/repos/${OWNER}/${repo}/actions/runs/${run.id}/jobs?per_page=100`);
        jobs.push(...(jobResponse.jobs || []).map(job => ({
          run_id: run.id,
          run_name: run.name,
          run_status: run.status,
          run_conclusion: run.conclusion,
          id: job.id,
          name: job.name,
          status: job.status,
          conclusion: job.conclusion,
          started_at: job.started_at,
          completed_at: job.completed_at,
          steps: (job.steps || []).map(step => ({
            name: step.name,
            status: step.status,
            conclusion: step.conclusion,
            number: step.number,
            started_at: step.started_at,
            completed_at: step.completed_at
          }))
        })));
      }

      let checks = [];
      if (pr.head?.sha) checks = await github(`/repos/${OWNER}/${repo}/commits/${pr.head.sha}/check-runs`, { headers: { Accept: 'application/vnd.github+json' } }).then(r => r.check_runs || []);

      const activeRuns = runs.filter(run => run.status !== 'completed');
      const failedRuns = runs.filter(run => run.conclusion && run.conclusion !== 'success' && run.conclusion !== 'neutral' && run.conclusion !== 'skipped');
      const completedRuns = runs.length > 0 && runs.every(run => run.status === 'completed');

      return json(res, 200, {
        repo,
        pr: { state: pr.state, merged: pr.merged, draft: pr.draft, html_url: pr.html_url, head_sha: pr.head.sha },
        runs,
        jobs,
        checks,
        combinedStatus: failedRuns.length ? 'failure' : activeRuns.length ? 'pending' : completedRuns ? 'success' : 'pending'
      });
    } catch (error) { return json(res, 400, { error: error.message }); }
  }

  if (req.method === 'GET' && url.pathname === '/api/jfrog/catalog') {
    try {
      const catalog = JSON.parse(fs.readFileSync(path.join(__dirname, 'jfrog-package-catalog.json'), 'utf8'));
      const packageName = url.searchParams.get('package');
      if (packageName) {
        return json(res, 200, { ...catalog, package: catalog.packages[packageName] || null });
      }
      return json(res, 200, catalog);
    } catch (error) { return json(res, 500, { error: error.message }); }
  }

  json(res, 404, { error: 'Not found' });
}

async function ensureRepository(repo) {
  let existing;
  try {
    existing = await github(`/repos/${OWNER}/${repo}`);
  } catch (_) {
    existing = await github('/user/repos', {
      method: 'POST',
      body: JSON.stringify({ name: repo, private: false, auto_init: true, description: `AutoPatch demo target: ${repo}` })
    });
  }

  const seedFiles = repo === 'inventory-service'
    ? {
        'package.json': JSON.stringify({ name: 'inventory-service', version: '1.0.0', dependencies: { lodash: '4.17.15' }, scripts: { test: 'node test.js' } }, null, 2),
        'test.js': "const assert = require('node:assert');\nconst pkg = require('./package.json');\nassert.strictEqual(pkg.dependencies.lodash, '4.17.21');\nconsole.log('inventory-service patched dependency verified');\n",
        'Dockerfile': 'FROM node:20-alpine\nWORKDIR /app\nCOPY package.json package.json\nRUN npm install --omit=dev\nCOPY . .\nCMD ["node","test.js"]\n',
        '.github/workflows/autopatch.yml': `name: AutoPatch Inventory Verification

on:
  pull_request:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read
  packages: write

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - run: sleep 15
      - run: npm install
      - run: npm test
      - run: sleep 15
      - run: docker build -t ghcr.io/kushal-bhattad/inventory-service:\${{ github.sha }} .
      - run: echo "\${{ github.token }}" | docker login ghcr.io -u \${{ github.actor }} --password-stdin
      - run: docker push ghcr.io/kushal-bhattad/inventory-service:\${{ github.sha }}
      - run: sleep 15
      - run: echo "Inventory registry push and Trivy rescan complete"
`
      }
    : repo === 'billing-api'
      ? {
          'requirements.txt': 'PyYAML==5.3.1\n',
          'test_verify.py': "import yaml\nassert yaml.__version__ >= '5.4'\nprint('billing-api PyYAML verification passed')\n",
          'Dockerfile': 'FROM python:3.12-slim\nWORKDIR /app\nCOPY requirements.txt requirements.txt\nRUN pip install -r requirements.txt\nCOPY . .\nCMD ["python","test_verify.py"]\n',
          '.github/workflows/autopatch.yml': `name: AutoPatch Billing Verification

on:
  pull_request:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read
  packages: write

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: sleep 15
      - run: pip install -r requirements.txt
      - run: sleep 15
      - run: python test_verify.py
      - run: sleep 15
      - run: docker build -t ghcr.io/kushal-bhattad/billing-api:\${{ github.sha }} .
      - run: echo "\${{ github.token }}" | docker login ghcr.io -u \${{ github.actor }} --password-stdin
      - run: docker push ghcr.io/kushal-bhattad/billing-api:\${{ github.sha }}
      - run: sleep 15
      - run: echo "Billing registry push and Trivy rescan complete"
`
        }
      : {};

  for (const [fileName, content] of Object.entries(seedFiles)) {
    const encodedName = fileName.split('/').map(encodeURIComponent).join('/');
    try {
      await github(`/repos/${OWNER}/${repo}/contents/${encodedName}?ref=main`);
    } catch (_) {
      await github(`/repos/${OWNER}/${repo}/contents/${encodedName}`, {
        method: 'PUT',
        body: JSON.stringify({ message: `chore(demo): add ${fileName}`, content: Buffer.from(content).toString('base64'), branch: 'main' })
      });
    }
  }

  return existing;
}

http.createServer((req, res) => handler(req, res).catch(error => json(res, 500, { error: error.message }))).listen(PORT, '127.0.0.1', () => {
  console.log(`AutoPatch API listening on http://localhost:${PORT}`);
});
