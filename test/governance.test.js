import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, mkdirSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

import { scan } from '../src/scan.js';
import { scanLocal } from '../src/local/scan-local.js';
import { applyPolicy, validatePolicy, STARTER_POLICY, STARTER_POLICY_TEXT } from '../src/policy.js';
import { parseJsonc } from '../src/local/parse.js';
import { compareWithBaseline } from '../src/baseline.js';
import { finalizeReport, verifyReport } from '../src/report/finalize.js';
import { renderHtml } from '../src/report/html.js';
import { renderMarkdown } from '../src/report/markdown.js';
import { renderSarif } from '../src/report/sarif.js';
import { CHECKS } from '../src/checks/registry.js';
import { MAPPING, OWASP_MCP, NIST } from '../src/checks/frameworks.js';
import { startBadServer } from '../fixtures/bad-server.mjs';
import { startGoodServer, GOOD_TOKEN } from '../fixtures/good-server.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const clone = (x) => JSON.parse(JSON.stringify(x));
let bad;
let good;
let tmp;
let badReport;

// Async so the in-process demo servers keep answering while the CLI runs.
function cli(args) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [join(root, 'bin/mcpready.js'), ...args], { cwd: tmp });
    let stdout = ''; let stderr = '';
    p.stdout.on('data', (d) => { stdout += d; });
    p.stderr.on('data', (d) => { stderr += d; });
    p.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

before(async () => {
  bad = await startBadServer();
  good = await startGoodServer();
  tmp = mkdtempSync(join(tmpdir(), 'mcpready-gov-'));
  badReport = await scan({ url: bad.url, active: true, lockPath: join(tmp, 'x.lock') });
});
after(() => {
  bad.server.close();
  good.server.close();
  rmSync(tmp, { recursive: true, force: true });
});

test('every check is mapped, with valid framework codes and a confidence level', () => {
  for (const c of CHECKS) {
    const m = MAPPING[c.id];
    assert.ok(m, `${c.id} has no mapping`);
    assert.ok(['high', 'medium', 'low'].includes(m.confidence), c.id);
    for (const o of m.owasp) assert.ok(OWASP_MCP.items[o], `${c.id}: unknown OWASP ${o}`);
    for (const n of m.nist) assert.ok(NIST.controls[n], `${c.id}: unknown NIST ${n}`);
  }
  const r = badReport.results.find((x) => x.id === 'MCP-L06');
  assert.equal(r.confidence, 'medium');
  assert.deepEqual(r.frameworks.owasp, ['MCP03', 'MCP06']);
  assert.ok(r.limits);
});

test('policy: risk acceptance with owner and expiry turns a blocking finding into a recorded decision', () => {
  const report = clone(badReport);
  const policy = {
    name: 'test', blockOn: 'high',
    acceptedRisks: [
      { check: 'MCP-X04', reason: 'Demo server only; never deployed', owner: 'sec@acme.test', approvedBy: 'CISO', expires: '2099-01-01' },
      { check: 'MCP-A01', reason: 'Accepted last year for the demo', owner: 'sec@acme.test', expires: '2020-01-01' },
    ],
  };
  const gate = applyPolicy(report, policy, new Date('2026-11-23T00:00:00Z'));
  const x4 = report.results.find((r) => r.id === 'MCP-X04');
  assert.equal(x4.status, 'accepted');
  assert.equal(x4.originalStatus, 'fail');
  assert.equal(gate.accepted.length, 1);
  assert.equal(gate.expired.length, 1);
  assert.equal(report.results.find((r) => r.id === 'MCP-A01').acceptanceExpired.expires, '2020-01-01');
  assert.equal(gate.decision, 'FAIL'); // other high failures remain
  assert.ok(!gate.reasons.some((r) => r.startsWith('MCP-X04')));
  assert.ok(gate.reasons.some((r) => r.startsWith('MCP-L06')));
  assert.ok(gate.reasons.some((r) => r.includes('MCP-A01') && r.includes('expired')) || gate.reasons.some((r) => r.startsWith('MCP-A01')) || report.results.find((r) => r.id === 'MCP-A01').severity !== 'high');
  // An accepted risk is still a risk: the grade does not improve.
  assert.equal(report.score.grade, badReport.score.grade);
});

test('policy: required checks, minimum grade, disabled checks and blockOn none', async () => {
  const goodNoToken = await scan({ url: good.url, lockPath: join(tmp, 'g.lock') });
  const r1 = clone(goodNoToken);
  const g1 = applyPolicy(r1, { blockOn: 'high', requireChecks: ['MCP-L06'] });
  assert.equal(g1.decision, 'FAIL');
  assert.match(g1.reasons[0], /MCP-L06 is required but was skipped/);

  const r2 = clone(badReport);
  const g2 = applyPolicy(r2, { blockOn: 'none', minGrade: 'C' });
  assert.equal(g2.decision, 'FAIL');
  assert.match(g2.reasons.join(), /Grade F is below the minimum C/);

  const r3 = clone(badReport);
  applyPolicy(r3, { blockOn: 'none', disabledChecks: [{ check: 'MCP-X03', reason: 'Origin enforced at the gateway' }] });
  const x3 = r3.results.find((r) => r.id === 'MCP-X03');
  assert.equal(x3.status, 'skip');
  assert.match(x3.message, /Disabled by policy: Origin enforced at the gateway/);
});

test('policy validation catches unusable acceptances', () => {
  const problems = validatePolicy({ blockOn: 'severe', minGrade: 'A+', acceptedRisks: [{ check: 'MCP-NOPE', reason: 'ok', expires: 'soon' }] });
  const text = problems.join('\n');
  for (const p of ['blockOn', 'minGrade', 'not a known check', 'reason must explain', 'owner is required', 'expires must be a date']) assert.ok(text.includes(p), p);
  assert.deepEqual(validatePolicy(STARTER_POLICY), []);
  const starter = parseJsonc(STARTER_POLICY_TEXT);
  assert.deepEqual(validatePolicy(starter), []);
  assert.equal(starter.acceptedRisks.length, 0, 'the starter policy must not accept any risk by itself');
});

test('baseline: new and resolved findings', () => {
  const before = clone(badReport);
  const after = clone(badReport);
  // Simulate a fix and a regression.
  after.results.find((r) => r.id === 'MCP-L05').status = 'pass';
  after.results.find((r) => r.id === 'MCP-L05').details = [];
  after.results.find((r) => r.id === 'MCP-L06').details.push('new_tool → description: tells the model to ignore instructions');
  const diff = compareWithBaseline(after, before, 'before.json');
  assert.equal(diff.resolved.length, 1);
  assert.equal(diff.resolved[0].id, 'MCP-L05');
  assert.equal(diff.newFindings.length, 1);
  assert.equal(diff.newFindings[0].id, 'MCP-L06');
  assert.ok(diff.sameTarget);
});

test('report fingerprint detects edits', () => {
  const r = finalizeReport(clone(badReport));
  assert.match(r.meta.reportId, /^MR-[0-9A-F]{12}$/);
  assert.equal(verifyReport(clone(r)).ok, true);
  const tampered = clone(r);
  tampered.score.grade = 'A';
  assert.equal(verifyReport(tampered).ok, false);
});

test('HTML report: decision, evidence, OWASP gaps, and escaped server content', () => {
  const r = clone(badReport);
  applyPolicy(r, { name: 'Acme approval', blockOn: 'high', acceptedRisks: [{ check: 'MCP-X04', reason: 'Demo server only; never deployed', owner: 'sec@acme.test', expires: '2099-01-01' }] });
  finalizeReport(r);
  const html = renderHtml(r, { preparedFor: 'Acme Corp <Security>', assessor: 'Jane Analyst' });
  assert.match(html, /^<!DOCTYPE html>/);
  assert.match(html, /Policy decision: FAIL/);
  assert.match(html, /Acme Corp &lt;Security&gt;/);
  assert.match(html, /Risk acceptance register/);
  assert.match(html, /Observed evidence/);
  assert.match(html, /MCP08<\/b> Lack of Audit and Telemetry<\/td><td>—<\/td><td><span class="gap">Not assessed/);
  assert.ok(!html.includes('<IMPORTANT>'), 'tool text from the server must be escaped');
  assert.match(html, /&lt;IMPORTANT&gt;/);
  assert.ok(html.includes(r.meta.reportId));
  assert.ok(!/<script/i.test(html), 'no scripts in the report');
  const md = renderMarkdown(r);
  assert.match(md, /## Policy decision: ❌ FAIL/);
  assert.match(md, /\*\*Related requirements:\*\* OWASP MCP03 Tool Poisoning/);
  const sarif = JSON.parse(renderSarif(r));
  const accepted = sarif.runs[0].results.find((x) => x.ruleId === 'MCP-X04');
  assert.equal(accepted.suppressions[0].status, 'accepted');
  assert.ok(sarif.runs[0].tool.driver.rules.find((x) => x.id === 'MCP-L06').properties.tags.includes('owasp-mcp03'));
});

test('CLI: init-policy, policy gate exit codes, baseline, verify, frameworks', async () => {
  const policyFile = join(tmp, 'mcpready.policy.json');
  let r = await cli(['init-policy', policyFile]);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(existsSync(policyFile));
  assert.equal((await cli(['init-policy', policyFile])).status, 2, 'never overwrites');

  const jsonOut = join(tmp, 'bad.json');
  r = await cli(['scan', bad.url, '--policy', policyFile, '--format', 'json', '--output', jsonOut, '--report', `html:${join(tmp, 'bad.html')}`]);
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stdout, /Policy decision {2}FAIL/);
  const saved = JSON.parse(readFileSync(jsonOut, 'utf8'));
  assert.equal(saved.gate.decision, 'FAIL');
  assert.ok(readFileSync(join(tmp, 'bad.html'), 'utf8').includes(saved.meta.reportId));

  r = await cli(['verify', jsonOut]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^OK {2}MR-/);

  r = await cli(['scan', good.url, '--token', GOOD_TOKEN, '--baseline', jsonOut, '--fail-on-new']);
  assert.match(r.stdout, /Since the baseline/);
  assert.match(r.stdout, /different target/);

  r = await cli(['frameworks']);
  assert.match(r.stdout, /MCP01 {2}Token Mismanagement & Secret Exposure/);
  assert.match(r.stdout, /MCP08 {2}Lack of Audit and Telemetry\n {8}not assessed/);

  assert.equal((await cli(['scan', bad.url, '--fail-on-new'])).status, 2, '--fail-on-new needs --baseline');
  writeFileSync(join(tmp, 'broken.policy.json'), JSON.stringify({ acceptedRisks: [{ check: 'MCP-A01' }] }));
  r = await cli(['scan', bad.url, '--policy', join(tmp, 'broken.policy.json')]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /owner is required/);
});

test('local scan: an empty config file is "no servers", not an error', async () => {
  const home = mkdtempSync(join(tmpdir(), 'mcpready-emptyfile-'));
  try {
    mkdirSync(join(home, '.gemini', 'config'), { recursive: true });
    writeFileSync(join(home, '.gemini', 'config', 'mcp_config.json'), '');
    const r = await scanLocal({ home, project: false, platform: 'linux', env: {}, ports: false, skills: false });
    const f = r.meta.inventory.find((x) => x.client === 'Antigravity');
    assert.equal(f.error, null);
    assert.equal(f.servers.length, 0);
    assert.equal(r.notes.length, 0);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
