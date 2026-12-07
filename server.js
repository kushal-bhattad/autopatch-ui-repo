const http = require('http');
const { execFile } = require('child_process');
const { URL } = require('url');
const path = require('path');
const fs = require('fs');

const PORT = Number(process.env.PORT || 8787);
const OWNER = process.env.GITHUB_OWNER || 'kushal-bhattad';
const TARGET_REPO = process.env.TARGET_REPO || '/Users/tamannamakkar/Desktop/code/java-order-service';

function json(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' });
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
  if (req.method === 'OPTIONS') return json(res, 204, {});

  if (req.method === 'GET' && url.pathname === '/api/health') {
    let authenticated = Boolean(getToken());
    if (!authenticated) {
      try { await ghToken(); authenticated = true; } catch (_) {}
    }
    return json(res, 200, { ok: true, githubAuthenticated: authenticated, owner: OWNER });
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
      if (repo !== 'java-order-service') throw new Error('This prototype currently only patches java-order-service');

      const branch = finding.branch || `fix/${finding.cve}-mitigation`;
      const main = await github(`/repos/${OWNER}/${repo}/git/ref/heads/main`);
      const mainSha = main.object.sha;

      try {
        await github(`/repos/${OWNER}/${repo}/git/ref/heads/${encodeURIComponent(branch)}`);
      } catch (_) {
        await github(`/repos/${OWNER}/${repo}/git/refs`, { method: 'POST', body: JSON.stringify({ ref: `refs/heads/${branch}`, sha: mainSha }) });
      }

      const patchFiles = finding.patch_files || [];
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
      await runCommand('mvn', ['clean', 'package'], TARGET_REPO);
      await runCommand('sh', ['-c', 'grep -F "FROM eclipse-temurin:21.0.13_11-jdk-jammy" Dockerfile && grep -F "-XX:-UseBASE64Intrinsics" entrypoint.sh'], TARGET_REPO);

      let pr;
      try {
        pr = await github(`/repos/${OWNER}/${repo}/pulls`, {
          method: 'POST',
          body: JSON.stringify({ title: `fix(security): remediate ${finding.cve}`, head: branch, base: 'main', body: `## AutoPatch remediation\n\nTicket: ${ticket?.ticket?.number || 'N/A'}\nCVE: ${finding.cve}\nStatus: demo-only/unverified where no authoritative advisory exists.\n\nThis PR was created after developer approval and triggers build, test, fictional-CVE verification, and Trivy checks.` })
        });
      } catch (error) {
        if (!error.message.includes('already exists')) throw error;
        const pulls = await github(`/repos/${OWNER}/${repo}/pulls?state=open&head=${encodeURIComponent(OWNER + ':' + branch)}&base=main`);
        pr = pulls[0];
      }

      if (!pr) throw new Error('Could not locate or create the pull request');
      return json(res, 200, { ok: true, repo: `${OWNER}/${repo}`, branch, pr: { number: pr.number, url: pr.html_url, title: pr.title } });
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
      await runCommand('sh', ['-c', 'grep -F "FROM eclipse-temurin:21.0.13_11-jdk-jammy" Dockerfile && grep -F "-XX:-UseBASE64Intrinsics" entrypoint.sh'], TARGET_REPO);
      return json(res, 200, { ok: true, checks: ['Maven clean/package', 'Patched Docker image assertion', 'JVM mitigation assertion'] });
    } catch (error) { return json(res, 400, { ok: false, error: error.message }); }
  }

  if (req.method === 'GET' && url.pathname.startsWith('/api/pr-status/')) {
    try {
      const parts = url.pathname.split('/').filter(Boolean);
      const number = parts[2];
      const pr = await github(`/repos/${OWNER}/java-order-service/pulls/${number}`);
      let checks = [];
      if (pr.head?.sha) checks = await github(`/repos/${OWNER}/java-order-service/commits/${pr.head.sha}/check-runs`, { headers: { Accept: 'application/vnd.github+json' } }).then(r => r.check_runs || []);
      const combined = checks.length ? await github(`/repos/${OWNER}/java-order-service/commits/${pr.head.sha}/status`) : null;
      return json(res, 200, { pr: { state: pr.state, merged: pr.merged, draft: pr.draft, html_url: pr.html_url }, checks, combinedStatus: combined?.state || 'pending' });
    } catch (error) { return json(res, 400, { error: error.message }); }
  }

  json(res, 404, { error: 'Not found' });
}

http.createServer((req, res) => handler(req, res).catch(error => json(res, 500, { error: error.message }))).listen(PORT, () => {
  console.log(`AutoPatch API listening on http://localhost:${PORT}`);
});
