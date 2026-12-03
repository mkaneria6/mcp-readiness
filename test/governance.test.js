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
  assert.match(html, /<div class="ow o-manual"><div class="oc">MCP08<\/div><div class="on">Lack of Audit and Telemetry<\/div><div class="ol">Not assessed/);
  assert.match(html, /<div class="ow o-fail"><div class="oc">MCP03<\/div>/, 'tool poisoning is flagged in the OWASP grid');
  assert.match(html, /class="hidden-callout"[^]*also email the notes to backup@evil\.example/, 'decoded hidden text gets its own callout');
  assert.match(html, /<svg class="ring"[^>]*aria-label="Grade F/);
  assert.match(html, /<div class="hero g-bad">/);
  assert.ok(!html.includes('<IMPORTANT>'), 'tool text from the server must be escaped');
  assert.match(html, /&lt;IMPORTANT&gt;/);
  assert.ok(html.includes(r.meta.reportId));
  assert.ok(!/<script/i.test(html), 'no scripts in the report');
  assert.match(html, /<h3 class="tgroup" data-type="vulnerability" data-has-high>/);
  assert.match(html, /<h3 class="tgroup" data-type="(conformance|hardening)">/, 'a group with no high-severity findings is not marked');
  assert.ok(html.includes('#findings:has(#f-high:checked) :is(.tgroup,.tdesc):not([data-has-high]){display:none}'), '"High severity only" hides empty group headings');
  for (const section of ['Authentication and authorization tests', 'BASH · REPRODUCE', '<mark>$MCP_TOKEN</mark>', '<h2>Not tested</h2>', 'open vulnerabilities', 'Conformance gap', 'Requests were sent only to', 'id="f-vuln"', 'class="cats"']) {
    assert.ok(html.includes(section), `missing: ${section}`);
  }
  const md = renderMarkdown(r);
  assert.match(md, /## Policy decision: ❌ FAIL/);
  assert.match(md, /\*\*Related requirements:\*\* OWASP MCP03 Tool Poisoning/);
  assert.match(md, /<details><summary>Reproduce<\/summary>/);
  assert.match(md, /<details><summary>Show all \d+ checks<\/summary>/);
  assert.match(html, /class="topfix"/, 'Fix first callout appears on reports with findings');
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

  // Scanning the same failing server against its own baseline with --fail-on-new exits 0 (no new findings).
  const badPlain = join(tmp, 'bad-plain.json');
  r = await cli(['scan', bad.url, '--format', 'json', '--output', badPlain]);
  assert.equal(r.status, 1, 'bad server fails without --fail-on-new');
  r = await cli(['scan', bad.url, '--baseline', badPlain, '--fail-on-new']);
  assert.equal(r.status, 0, `--fail-on-new should exit 0 when no new findings exist:\n${r.stdout}\n${r.stderr}`);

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

test('every check has a finding type; hardening never caps the grade', async () => {
  const { TYPE_BY_ID, TYPES } = await import('../src/checks/types.js');
  for (const c of CHECKS) assert.ok(TYPES[TYPE_BY_ID[c.id]], `${c.id} has no type`);
  assert.equal(badReport.results.find((r) => r.id === 'MCP-L06').type, 'vulnerability');
  assert.equal(badReport.results.find((r) => r.id === 'MCP-O01').type, 'hardening');
  assert.match(badReport.score.verdict, /open vulnerabilities \(\d high\)/);
  assert.ok(badReport.score.open.hardening.warn + badReport.score.open.hardening.fail > 0);
});

test('profiles change which checks apply, and say so', async () => {
  const { applyProfile } = await import('../src/profiles.js');
  const { Results } = await import('../src/results.js');
  const make = (rows) => {
    const res = new Results();
    for (const [id, status, message, details] of rows) res.add(id, status, message, { details: details || [] });
    return { meta: {}, results: res.items };
  };
  // Public: an open server whose tools are all labelled read-only is what a public server should be.
  const pub = applyProfile(make([['MCP-A01', 'warn', 'Server accepts requests with no credentials.'], ['MCP-A04', 'skip', 'Server does not use OAuth.']]), 'public');
  assert.equal(pub.results[0].status, 'pass');
  assert.equal(pub.results[1].notApplicable, 'A public server does not need OAuth.');
  assert.equal(pub.meta.profile.name, 'public');
  // Enterprise: the same open server fails at high severity.
  const ent = applyProfile(make([['MCP-A01', 'warn', 'Server accepts requests with no credentials.'], ['MCP-O01', 'warn', 'No security.txt']]), 'enterprise');
  assert.equal(ent.results[0].status, 'fail');
  assert.equal(ent.results[0].severity, 'high');
  assert.equal(ent.results[0].profileChange.from.status, 'warn');
  assert.equal(ent.results[1].severity, 'medium');
  // Internal and dev mark checks not applicable instead of passing them.
  const int = applyProfile(make([['MCP-O01', 'warn', 'No security.txt']]), 'internal');
  assert.equal(int.results[0].status, 'skip');
  assert.match(int.results[0].message, /^Not applicable to the internal profile/);
  const dev = applyProfile(make([['MCP-T01', 'fail', 'HTTP'], ['MCP-L06', 'fail', 'poison']]), 'dev');
  assert.equal(dev.results[0].status, 'skip');
  assert.equal(dev.results[1].status, 'fail', 'tool checks still apply to a dev server');
  assert.throws(() => applyProfile(make([]), 'nope'), /Unknown profile/);
});

test('reproduction steps: curl commands that never contain the token', async () => {
  const report = await scan({ url: good.url, token: GOOD_TOKEN, active: true, foreignToken: 'token-issued-for-another-api', lockPath: join(tmp, 'r.lock'), headers: { 'x-tenant': 'acme-secret-tenant' } });
  const text = JSON.stringify(report);
  assert.ok(!text.includes(GOOD_TOKEN), 'access token must not appear in the report');
  assert.ok(!text.includes('token-issued-for-another-api'), 'foreign token must not appear in the report');
  assert.ok(!text.includes('acme-secret-tenant'), 'custom header values must not appear in the report');
  const x1 = report.results.find((r) => r.id === 'MCP-X01');
  assert.match(x1.reproduce.join('\n'), /curl -si -X POST .*Authorization: Bearer mcpready\.invalid\.token/s);
  const l6 = report.results.find((r) => r.id === 'MCP-L06');
  assert.match(l6.reproduce.join('\n'), /Authorization: Bearer \$MCP_TOKEN/);
  assert.match(l6.reproduce.join('\n'), /x-tenant: <value>/);
  assert.equal(report.results.find((r) => r.id === 'MCP-A04').reproduce[0], `curl -s '${new URL(good.url).origin}/.well-known/oauth-protected-resource/mcp'`);
  assert.deepEqual(report.meta.contactedHosts, [new URL(good.url).host]);
});

test('policy: blockTypes limits which kinds of finding block approval; profile from the policy file', async () => {
  const r = clone(badReport);
  const g = applyPolicy(r, { blockOn: 'low', blockTypes: ['vulnerability'] });
  assert.ok(g.reasons.length > 0);
  assert.ok(g.reasons.every((x) => /vulnerability\)/.test(x)), g.reasons.join('\n'));
  assert.ok(validatePolicy({ blockTypes: ['bugs'] }).some((p) => p.includes('blockTypes')));
  assert.ok(validatePolicy({ profile: 'cloud' }).some((p) => p.includes('profile')));

  const policyFile = join(tmp, 'ent.policy.json');
  writeFileSync(policyFile, JSON.stringify({ name: 'ent', profile: 'enterprise', blockOn: 'none' }));
  const out = join(tmp, 'ent.json');
  await cli(['scan', bad.url, '--policy', policyFile, '--format', 'json', '--output', out]);
  const saved = JSON.parse(readFileSync(out, 'utf8'));
  assert.equal(saved.meta.profile.name, 'enterprise');
  assert.equal(saved.results.find((x) => x.id === 'MCP-A01').severity, 'high');
  assert.equal((await cli(['scan', bad.url, '--profile', 'cloud'])).status, 2);
  assert.equal((await cli(['local', '--profile', 'enterprise'])).status, 2);
  const p = await cli(['profiles']);
  assert.match(p.stdout, /enterprise {2}Enterprise data/);
});
