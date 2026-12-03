import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

import { assess, starterReview, verifyAssessment, errorsIn, defaultPriority } from '../src/assess/review.js';
import { renderAssessmentHtml, quickWins, contrastInk } from '../src/report/assessment-html.js';
import { inlineLogo } from '../src/assess/cli-assess.js';
import { IMPACT } from '../src/assess/impact.js';
import { CHECKS } from '../src/checks/registry.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const cli = join(root, 'bin', 'mcpready.js');
const example = JSON.parse(readFileSync(join(root, 'examples', 'review.example.json'), 'utf8'));
let dir;
let scanFile;
let scan;

before(() => {
  dir = mkdtempSync(join(tmpdir(), 'mcpready-assess-'));
  scanFile = join(dir, 'scan.json');
  // The demo builds a fake home folder; nothing on this machine is read.
  const r = spawnSync(process.execPath, [join(root, 'fixtures', 'demo-home.mjs'), '--format', 'json', '--output', scanFile], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  scan = JSON.parse(readFileSync(scanFile, 'utf8'));
  // Keep the example's accepted risk in date whenever the tests run.
  // The example names its logo by file path; the CLI inlines it the same way.
  example.assessor.logo = inlineLogo(example, join(root, 'examples', 'review.example.json')).assessor.logo;
  example.findings['MCP-C03'].expires = new Date(Date.parse(scan.meta.finishedAt) + 90 * 86400000).toISOString().slice(0, 10);
});
after(() => rmSync(dir, { recursive: true, force: true }));

const clone = (x) => JSON.parse(JSON.stringify(x));
const messages = (doc) => errorsIn(doc).map((i) => i.message).join('\n');

test('every check has plain-language wording', () => {
  for (const c of CHECKS) {
    assert.ok(IMPACT[c.id], `${c.id} has no entry in impact.js`);
    for (const k of ['problem', 'good', 'impact']) assert.ok(IMPACT[c.id][k], `${c.id}.${k} is empty`);
  }
});

test('starter review lists every flag and is refused until filled in', () => {
  const review = starterReview(scan);
  const flagged = scan.results.filter((r) => ['fail', 'warn'].includes(r.status)).map((r) => r.id);
  assert.deepEqual(Object.keys(review.findings).sort(), flagged.sort());
  const doc = assess(scan, review);
  assert.match(messages(doc), /client\.name is empty/);
  assert.match(messages(doc), /assessor\.firm is empty/);
  assert.match(messages(doc), /MCP-C01 .* has no verdict/);
  assert.equal(doc.findings.every((f) => !f.reviewed), true);
});

test('the example review produces a clean, prioritised assessment', () => {
  const doc = assess(scan, example);
  assert.deepEqual(errorsIn(doc), []);
  assert.equal(doc.overall, 'critical');
  // Windows has no Unix file modes, so the permission check (MCP-C07, medium) is skipped there.
  const win = process.platform === 'win32';
  assert.deepEqual(doc.counts, { critical: 3, high: 2, medium: win ? 1 : 2, low: 1 });
  assert.equal(doc.findings.length, win ? 7 : 8);
  assert.equal(doc.findings[0].id, 'MCP-C01');
  const c01 = doc.findings.find((f) => f.id === 'MCP-C01');
  assert.equal(c01.itemsRuledOut, 1);
  assert.equal(c01.details.some((d) => d.includes('env.API_KEY')), false);
  assert.equal(doc.ruledOut.find((r) => r.id === 'MCP-C01').partial, true);
  assert.deepEqual(doc.accepted.map((a) => a.id), ['MCP-C03']);
  assert.equal(doc.findings.find((f) => f.id === 'MCP-C06').priority, 'low');
  assert.equal(doc.findings.find((f) => f.id === 'MCP-C06').due, null);
  assert.match(doc.meta.assessmentId, /^MA-[0-9A-F]{12}$/);
  assert.equal(verifyAssessment(doc).ok, true);
});

test('deadlines follow the priority: critical 7, high 30, medium 90 days', () => {
  const doc = assess(scan, example);
  const day = (iso) => Date.parse(iso) / 86400000;
  for (const f of doc.findings) {
    const want = { critical: 7, high: 30, medium: 90, low: null }[f.priority];
    if (want === null) assert.equal(f.due, null);
    else assert.equal(day(f.due) - day(doc.meta.date), want, f.ref);
  }
});

test('template letterhead and empty reasons are refused (the problems in a real report)', () => {
  const review = clone(example);
  review.client.name = 'My Workstation';
  review.assessor.firm = 'Your Company Name';
  review.assessor.website = 'www.example.com';
  review.assessor.email = 'security@example.com';
  review.findings['MCP-K02'] = { verdict: 'false_positive', reason: 'Reviewed by the analyst and found to be a false alarm.' };
  const doc = assess(scan, review);
  const m = messages(doc);
  assert.match(m, /client\.name still holds template text/);
  assert.match(m, /assessor\.firm still holds template text/);
  assert.match(m, /assessor\.website still holds template text/);
  assert.match(m, /assessor\.email still holds template text/);
  assert.match(m, /MCP-K02: a false alarm needs a reason/);

  // A reason that says what the flagged thing really is passes.
  review.client.name = 'Northwind Robotics';
  review.assessor = clone(example.assessor);
  review.findings['MCP-K02'].reason = 'The flagged curl line downloads our own signed installer from an internal host the team controls.';
  assert.deepEqual(errorsIn(assess(scan, review)), []);
});

test('changing a priority needs a reason; accepted risks need owner and expiry', () => {
  const review = clone(example);
  review.findings['MCP-C06'] = { verdict: 'confirmed', priority: 'high' };
  review.findings['MCP-C08'] = { verdict: 'accepted', reason: 'Auto-approve is limited to read-only tools on this laptop.' };
  review.findings['MCP-C03'].expires = '2020-01-01';
  const m = messages(assess(scan, review));
  assert.match(m, /MCP-C06: the priority was changed from low to high/);
  assert.match(m, /MCP-C08: an accepted risk needs an owner/);
  assert.match(m, /MCP-C08: an accepted risk needs an expiry date/);
  assert.match(m, /MCP-C03: the risk acceptance expired/);
});

test('ruling out every flagged line makes the whole finding a false alarm', () => {
  const review = clone(example);
  review.findings['MCP-C06'] = {
    verdict: 'confirmed',
    items: [
      { match: 'server-github', reason: 'The GitHub server is installed from an internal mirror that only serves reviewed versions.' },
      { match: '@acme/files-mcp', reason: 'The files server is an in-house package published only by the platform team after review.' },
    ],
  };
  const doc = assess(scan, review);
  assert.deepEqual(errorsIn(doc), []);
  assert.equal(doc.findings.some((f) => f.id === 'MCP-C06'), false);
  assert.equal(doc.ruledOut.find((r) => r.id === 'MCP-C06').partial, false);
});

test('unknown IDs and decisions for passed checks are reported', () => {
  const review = clone(example);
  review.findings['MCP-Z99'] = { verdict: 'confirmed' };
  review.findings['MCP-C04'] = { verdict: 'confirmed' };
  const doc = assess(scan, review);
  assert.match(messages(doc), /MCP-Z99: there is no check with this ID/);
  assert.ok(doc.issues.some((i) => i.level === 'warning' && /MCP-C04/.test(i.message)));
});

test('a tampered scan or assessment is detected', () => {
  const tampered = clone(scan);
  tampered.results.find((r) => r.id === 'MCP-C01').status = 'pass';
  assert.match(messages(assess(tampered, example)), /does not match its fingerprint/);

  const doc = assess(scan, example);
  const edited = clone(doc);
  edited.findings[0].priority = 'low';
  assert.equal(verifyAssessment(edited).ok, false);
  const edited2 = clone(doc);
  edited2.scan.results[0].message = 'changed';
  assert.equal(verifyAssessment(edited2).ok, false);
});

test('a retest shows what was fixed, what is still open and what is new', () => {
  const first = assess(scan, example);
  const previous = clone(first);
  previous.findings.push({ id: 'MCP-N01', ref: 'R-09', problem: 'An AI tool server is reachable from the network without login' });
  previous.findings = previous.findings.filter((f) => f.id !== 'MCP-C08');
  const doc = assess(scan, example, { previous });
  assert.deepEqual(doc.comparison.fixed.map((f) => f.id), ['MCP-N01']);
  assert.equal(doc.findings.find((f) => f.id === 'MCP-C08').retest, 'new');
  assert.equal(doc.findings.find((f) => f.id === 'MCP-C01').retest, 'still-open');
});

test('HTML report: plain language, escaped input, draft watermark', () => {
  const html = renderAssessmentHtml(assess(scan, example));
  assert.match(html, /Passwords or API keys are stored in plain text/);
  assert.match(html, /4 secrets stored in plain text/);
  assert.doesNotMatch(html, /\d+ [a-z -]+\((e?s)\)/i, 'scanner "(s)" plurals leak into the client report');
  assert.doesNotMatch(html, /DRAFT ·/);

  const hostile = clone(example);
  hostile.client.name = 'Evil <img src=x onerror=alert(1)></script>';
  const h2 = renderAssessmentHtml(assess(scan, hostile));
  assert.doesNotMatch(h2, /<img src=x/);
  assert.equal((h2.match(/<\/script>/g) || []).length, 3, 'only the three real script tags close');

  const draft = renderAssessmentHtml(assess(scan, starterReview(scan)));
  assert.match(draft, /<title>DRAFT ·/);
  assert.match(draft, /Not yet reviewed by an analyst/);
});

test('letterhead: logo and accent colour are validated; quick wins and the executive summary are built', () => {
  const a = assess(scan, example);
  assert.match(a.meta.assessor.logo, /^data:image\/svg\+xml;base64,/);
  assert.equal(a.meta.assessor.accentColor, '#0e6e6e');
  assert.equal(errorsIn(a).length, 0);
  const html = renderAssessmentHtml(a);
  assert.match(html, /<img class="logo" src="data:image\/svg\+xml;base64,[^"]+" alt="Harbor Light Security logo">/);
  assert.match(html, /:root\{--accent:#0e6e6e;--link:#0e6e6e;--brand:#0e6e6e\}/);
  assert.match(html, /id="copy-exec"/);
  assert.match(html, /<nav class="toc no-print" aria-label="Contents">/);
  assert.match(html, /Top 3 quick wins/);
  const wins = quickWins(a);
  assert.equal(wins.length, 3);
  assert.ok(wins.every((w) => a.findings.some((f) => f.ref === w.ref)), 'quick wins are confirmed findings only');
  const data = JSON.parse(html.match(/<script type="application\/json" id="data">(.*?)<\/script>/s)[1]);
  assert.match(data.exec, /^Northwind Robotics · MCP Security Assessment\n/);
  assert.match(data.exec, /Overall risk: Critical/);
  assert.match(data.exec, /Top actions:\n1\. \[Critical\]/);

  const bad = clone(example);
  bad.assessor.logo = 'javascript:alert(1)';
  bad.assessor.accentColor = 'red;}body{display:none';
  const b = assess(scan, bad);
  assert.equal(b.meta.assessor.logo, undefined);
  assert.equal(b.meta.assessor.accentColor, undefined);
  const warned = b.issues.filter((i) => i.level === 'warning').map((i) => i.message).join('\n');
  assert.match(warned, /assessor\.logo must be/);
  assert.match(warned, /assessor\.accentColor "red;/);
  const bh = renderAssessmentHtml(b);
  assert.doesNotMatch(bh, /javascript:|--accent:red|src="javascript/);
  assert.match(bh, /:root{--brand:var\(--accent\)}/);
  assert.doesNotMatch(bh, /<img class="logo"/);
  assert.match(bh, /class="owgrid"/, 'OWASP visual tile grid in assessment HTML');
  assert.match(bh, /class="f-items"/, 'chip-formatted affected items in assessment HTML');
  // Light accent color gets dark button ink for contrast.
  const lightBrand = clone(example);
  lightBrand.assessor.accentColor = '#f5b85a';
  const lh = renderAssessmentHtml(assess(scan, lightBrand));
  assert.match(lh, /--btn-ink:#15202b/);
  // Mid-tones get whichever ink reads better (orange: dark 5.5:1 beats white 3.0:1).
  assert.equal(contrastInk('#e07b39'), '#15202b');
  assert.equal(contrastInk('#1f8fd1'), '#15202b');
  assert.equal(contrastInk('#0e6e6e'), '#ffffff');
  assert.equal(contrastInk('#1f4e8c'), '#ffffff');

  assert.throws(() => inlineLogo({ assessor: { logo: 'missing.png' } }, join(dir, 'r.json')), /no such file/);
  assert.throws(() => inlineLogo({ assessor: { logo: 'logo.bmp' } }, join(dir, 'r.json')), /use a \.png/);
});

test('CLI: init-review, assess refuses incomplete reviews, verify accepts assessments', () => {
  const run = (...args) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', cwd: dir });
  const reviewFile = join(dir, 'review.json');
  assert.equal(run('init-review', scanFile, reviewFile).status, 0);
  assert.equal(run('init-review', scanFile, reviewFile).status, 2, 'never overwrites');

  const refused = run('assess', scanFile, '--review', reviewFile, '--output', join(dir, 'r.html'));
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /not ready to send/);

  assert.equal(run('assess', scanFile, '--review', reviewFile, '--draft', '--output', join(dir, 'draft.html')).status, 0);

  const exFile = join(dir, 'example.json');
  writeFileSync(exFile, JSON.stringify(example));
  const ok = run('assess', scanFile, '--review', exFile, '--output', join(dir, 'report.html'), '--report', `json:${join(dir, 'assessment.json')}`);
  assert.equal(ok.status, 0, ok.stderr);
  const v = run('verify', join(dir, 'assessment.json'));
  assert.equal(v.status, 0);
  assert.match(v.stdout, /^OK {2}MA-/);
  assert.equal(run('assess', join(dir, 'assessment.json'), '--review', exFile).status, 2, 'an assessment is not a scan');
});

test('default priorities never invent a critical', () => {
  for (const c of CHECKS) {
    for (const type of ['vulnerability', 'conformance', 'hardening']) assert.notEqual(defaultPriority({ ...c, type }), 'critical');
  }
});
