// Turns a scan plus an analyst's review into a client assessment.
//
// The scan says what the automated checks saw. The review records what a
// person decided about every flag: confirmed (with a priority), a false alarm
// (with the reason), or an accepted risk (with an owner and an expiry). The
// assessment keeps both, fingerprints them together, and lists every problem
// that would make the report unfit to send ("issues"), such as template
// letterhead or a flag nobody reviewed.

import { createHash } from 'node:crypto';
import { stableStringify } from '../lock.js';
import { verifyReport } from '../report/finalize.js';
import { CHECK_BY_ID, SEVERITY_WEIGHT } from '../checks/registry.js';
import { OWASP_GAPS, OWASP_MCP } from '../checks/frameworks.js';
import { TYPES } from '../checks/types.js';
import { VERSION, TOOL_NAME } from '../version.js';
import { plain } from './impact.js';

export const ASSESSMENT_SCHEMA_VERSION = '1';

export const PRIORITIES = ['critical', 'high', 'medium', 'low'];
export const PRIORITY_INFO = {
  critical: { label: 'Critical', days: 7, deadline: 'Within 7 days', meaning: 'Can be exploited now and leads directly to data loss or account takeover.' },
  high: { label: 'High', days: 30, deadline: 'Within 30 days', meaning: 'A serious weakness an attacker could use with modest effort.' },
  medium: { label: 'Medium', days: 90, deadline: 'Within 90 days', meaning: 'A real gap that raises risk, or breaks a requirement buyers and AI clients rely on.' },
  low: { label: 'Low', days: null, deadline: 'Next planned release', meaning: 'Best-practice improvement; not a hole by itself.' },
};
const VERDICTS = ['confirmed', 'false_positive', 'accepted'];
const FLAGGED = new Set(['fail', 'warn', 'accepted']);

// What the scanner's own rating maps to before an analyst weighs in.
// Critical is never automatic: it needs a person to judge business impact.
export function defaultPriority(r) {
  if (r.type === 'hardening') return 'low';
  if (r.type === 'conformance') return r.severity === 'high' ? 'medium' : 'low';
  if (r.severity === 'high') return 'high';
  return r.severity === 'medium' ? 'medium' : 'low';
}

// Template text that must never reach a client.
const PLACEHOLDER = /your\s*(company|firm|client|name|org)|example\.(com|org|net)|my workstation|lorem|\btbd\b|\btodo\b|changeme|acme\b|<[^>]+>/i;

// A reason has to say why. Strip the words people use to say nothing.
const FILLER = new Set('reviewed review by the analyst and found to be a an false alarm positive not issue risk problem this is was it checked benign ok okay fine n/a na no real fp confirmed accepted'.split(' '));
function saysWhy(reason) {
  if (typeof reason !== 'string') return false;
  const words = reason.toLowerCase().replace(/[^a-z0-9/\s-]/g, ' ').split(/\s+/).filter(Boolean);
  return words.filter((w) => !FILLER.has(w)).length >= 4;
}

const isDate = (s) => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s));
const addDays = (iso, days) => new Date(Date.parse(iso) + days * 86400000).toISOString().slice(0, 10);

export function loadReview(text, file = 'review') {
  let review;
  try { review = JSON.parse(text); } catch (e) { throw new Error(`could not read ${file}: ${e.message}`); }
  if (!review || typeof review !== 'object' || Array.isArray(review)) throw new Error(`${file} must be a JSON object`);
  return review;
}

// A starter review listing every flag the scan raised, for the analyst to fill in.
export function starterReview(scan) {
  const findings = {};
  for (const r of scan.results.filter((x) => FLAGGED.has(x.status))) {
    findings[r.id] = {
      verdict: '',
      priority: defaultPriority(r),
      reason: '',
      _scanner: `${r.status} · ${r.severity} ${r.type} · ${r.title}`,
      _flagged: r.details.slice(0, 10),
    };
  }
  return {
    $schema: 'mcpready-review/1',
    _help: 'For each finding set verdict to confirmed, false_positive or accepted. A reason is required for false_positive, accepted, and any priority different from the one suggested. To rule out single items, add "items": [{"match": "text from _flagged", "verdict": "false_positive", "reason": "..."}]. Fields starting with _ are ignored.',
    client: { name: '', system: scan.meta.kind === 'local' ? 'AI tools on this computer' : scan.meta.target },
    assessor: { firm: '', analyst: '', email: '', website: '', logo: '', accentColor: '' },
    classification: 'Confidential',
    findings,
  };
}

function lintBranding(review, issues) {
  const err = (m) => issues.push({ level: 'error', message: m });
  if (!review.client?.name) err('client.name is empty: say who the report is for.');
  if (!review.assessor?.firm) err('assessor.firm is empty: say who performed the assessment.');
  const fields = { 'client.name': review.client?.name, 'client.system': review.client?.system, 'assessor.firm': review.assessor?.firm, 'assessor.analyst': review.assessor?.analyst, 'assessor.email': review.assessor?.email, 'assessor.website': review.assessor?.website };
  for (const [k, v] of Object.entries(fields)) {
    if (typeof v === 'string' && PLACEHOLDER.test(v)) err(`${k} still holds template text ("${v}").`);
  }
}

const LOGO_URI = /^data:image\/(png|jpeg|gif|webp|svg\+xml);base64,[A-Za-z0-9+/=]+$/;
export const LOGO_MAX_BYTES = 512 * 1024;
const HEX_COLOR = /^#[0-9a-fA-F]{6}$/;

// Letterhead: a logo (already inlined as a data: URI by the CLI) and an accent
// colour. Anything that fails validation is dropped with a warning, never rendered.
function brandOf(assessor = {}, warn) {
  const out = {};
  const logo = typeof assessor.logo === 'string' ? assessor.logo.replace(/\s+/g, '') : '';
  if (logo) {
    if (!LOGO_URI.test(logo)) warn('assessor.logo must be a PNG, JPEG, GIF, WebP or SVG file path, or a base64 data:image URI; the logo was left out.');
    else if (logo.length > LOGO_MAX_BYTES * 1.4) warn(`assessor.logo is larger than ${LOGO_MAX_BYTES / 1024} KB; the logo was left out.`);
    else out.logo = logo;
  }
  const color = typeof assessor.accentColor === 'string' ? assessor.accentColor.trim() : '';
  if (color) {
    if (!HEX_COLOR.test(color)) warn(`assessor.accentColor "${color}" is not a #rrggbb colour; the default colour was used.`);
    else out.accentColor = color.toLowerCase();
  }
  return out;
}

export function assess(scan, review, { previous = null } = {}) {
  const issues = [];
  const err = (m) => issues.push({ level: 'error', message: m });
  const warn = (m) => issues.push({ level: 'warning', message: m });

  const verified = verifyReport(scan);
  if (!verified.ok) err(`The scan report ${scan.meta?.reportId || ''} does not match its fingerprint (${verified.reason}). Re-run the scan; never edit scan.json by hand.`);
  lintBranding(review, issues);

  const date = isDate(review.date) ? review.date : (scan.meta.finishedAt || new Date().toISOString()).slice(0, 10);
  const decisions = review.findings || {};
  for (const id of Object.keys(decisions)) {
    if (!CHECK_BY_ID[id]) err(`findings.${id}: there is no check with this ID.`);
    else if (!scan.results.some((r) => r.id === id && FLAGGED.has(r.status))) warn(`findings.${id}: the scan did not flag this check, so the decision is ignored.`);
  }

  const findings = [];
  const ruledOut = [];
  const accepted = [];
  for (const r of scan.results.filter((x) => FLAGGED.has(x.status))) {
    const d = decisions[r.id] || {};
    const words = plain(r.id);
    const base = {
      id: r.id,
      title: r.title,
      problem: words.problem || r.title,
      impact: d.impact || words.impact || '',
      fix: d.fix || r.fix,
      scanStatus: r.status,
      scannerSeverity: r.severity,
      type: r.type,
      typeLabel: TYPES[r.type]?.label || r.type,
      category: r.category,
      message: r.message,
      evidence: r.evidence || [],
      reproduce: r.reproduce || [],
      frameworks: r.frameworks,
      confidence: r.confidence,
      limits: r.limits || null,
      refUrl: r.ref,
      analystNote: d.note || null,
    };

    // Policy acceptances made at scan time carry over as accepted risks.
    if (r.status === 'accepted' && !d.verdict) {
      accepted.push({ ...base, details: r.details, reason: r.acceptance?.reason || 'Accepted under the approval policy.', owner: r.acceptance?.owner || '', expires: r.acceptance?.expires || '' });
      continue;
    }
    if (d.verdict && !VERDICTS.includes(d.verdict)) err(`findings.${r.id}.verdict must be one of ${VERDICTS.join(', ')} (got "${d.verdict}").`);

    // Item-level rulings: rule out single flagged lines, keep the rest.
    const itemRulings = Array.isArray(d.items) ? d.items : [];
    const ruledItems = [];
    let details = [...r.details];
    for (const [i, it] of itemRulings.entries()) {
      if (!it?.match) { err(`findings.${r.id}.items[${i}] needs a "match" (text from the flagged line).`); continue; }
      if (it.verdict && it.verdict !== 'false_positive') { err(`findings.${r.id}.items[${i}].verdict can only be false_positive.`); continue; }
      if (!saysWhy(it.reason)) err(`findings.${r.id}.items[${i}]: give a reason that explains why "${it.match}" is not a risk.`);
      const hit = details.filter((x) => x.includes(it.match));
      if (!hit.length) { warn(`findings.${r.id}.items[${i}]: "${it.match}" matches none of the flagged lines.`); continue; }
      details = details.filter((x) => !x.includes(it.match));
      ruledItems.push({ match: it.match, lines: hit, reason: it.reason || '' });
    }
    // Every flagged line ruled out one by one means the whole finding is a false alarm.
    const allItemsRuledOut = ruledItems.length > 0 && r.details.length > 0 && !details.length;
    const verdict = allItemsRuledOut && d.verdict !== 'accepted' ? 'false_positive' : d.verdict;
    if (!verdict) err(`${r.id} (${r.title}) was flagged by the scan but has no verdict in the review. It is shown as confirmed until someone decides.`);
    const itemReasons = ruledItems.map((x) => x.reason).join(' ');
    if (verdict === 'false_positive') {
      if (!allItemsRuledOut && !saysWhy(d.reason)) err(`${r.id}: a false alarm needs a reason that says why it is not a risk (for example what the flagged value really is).`);
      ruledOut.push({ ...base, partial: false, items: ruledItems, reason: d.reason || itemReasons });
      continue;
    }
    if (ruledItems.length) ruledOut.push({ ...base, partial: true, items: ruledItems, reason: itemReasons });
    if (verdict === 'accepted') {
      if (!saysWhy(d.reason)) err(`${r.id}: an accepted risk needs a reason that explains why it is acceptable.`);
      if (!d.owner) err(`${r.id}: an accepted risk needs an owner.`);
      if (!isDate(d.expires)) err(`${r.id}: an accepted risk needs an expiry date (YYYY-MM-DD).`);
      else if (d.expires < date) err(`${r.id}: the risk acceptance expired on ${d.expires}.`);
      accepted.push({ ...base, details, reason: d.reason || '', owner: d.owner || '', expires: d.expires || '' });
      continue;
    }

    const suggested = defaultPriority(r);
    const priority = PRIORITIES.includes(d.priority) ? d.priority : suggested;
    if (d.priority && !PRIORITIES.includes(d.priority)) err(`findings.${r.id}.priority must be one of ${PRIORITIES.join(', ')}.`);
    const changed = priority !== suggested;
    if (changed && !saysWhy(d.priorityReason || d.reason)) err(`${r.id}: the priority was changed from ${suggested} to ${priority}; say why in priorityReason.`);
    const info = PRIORITY_INFO[priority];
    findings.push({
      ...base,
      details,
      itemsRuledOut: r.details.length - details.length,
      priority,
      reviewed: Boolean(d.verdict),
      suggestedPriority: suggested,
      priorityReason: changed ? (d.priorityReason || d.reason || '') : null,
      reason: d.reason || '',
      owner: d.owner || '',
      due: d.due && isDate(d.due) ? d.due : (info.days ? addDays(date, info.days) : null),
      deadline: info.deadline,
    });
  }

  const rank = (p) => PRIORITIES.indexOf(p);
  findings.sort((a, b) => rank(a.priority) - rank(b.priority)
    || (SEVERITY_WEIGHT[b.scannerSeverity] ?? 0) * (TYPES[b.type]?.weight ?? 1) - (SEVERITY_WEIGHT[a.scannerSeverity] ?? 0) * (TYPES[a.type]?.weight ?? 1)
    || a.id.localeCompare(b.id));
  findings.forEach((f, i) => { f.ref = `R-${String(i + 1).padStart(2, '0')}`; });

  const counts = Object.fromEntries(PRIORITIES.map((p) => [p, findings.filter((f) => f.priority === p).length]));
  const overall = PRIORITIES.find((p) => counts[p]) || 'none';

  const passed = scan.results.filter((r) => r.status === 'pass').map((r) => ({ id: r.id, title: r.title, good: plain(r.id).good || r.title, category: r.category }));
  const groups = new Map();
  for (const r of scan.results.filter((x) => x.status === 'skip')) {
    if (!groups.has(r.message)) groups.set(r.message, []);
    groups.get(r.message).push({ id: r.id, title: plain(r.id).good || r.title });
  }
  const notTested = [...groups].map(([reason, checks]) => ({ reason, checks }));
  const ran = scan.results.filter((r) => r.status !== 'skip').length;

  const owasp = Object.entries(OWASP_MCP.items).map(([code, name]) => {
    const related = scan.results.filter((r) => r.frameworks?.owasp?.includes(code) && r.status !== 'skip');
    return {
      code, name,
      checked: related.length,
      confirmed: findings.filter((f) => f.frameworks?.owasp?.includes(code)).map((f) => f.ref),
      gap: OWASP_GAPS[code] || (!related.length ? 'No check in this assessment covers this category.' : null),
    };
  });

  let comparison = null;
  if (previous) {
    const prev = previous.findings || [];
    const nowIds = new Set(findings.map((f) => f.id));
    const prevIds = new Set(prev.map((f) => f.id));
    comparison = {
      assessmentId: previous.meta?.assessmentId || null,
      date: previous.meta?.date || null,
      fixed: prev.filter((f) => !nowIds.has(f.id)).map((f) => ({ id: f.id, problem: f.problem, ref: f.ref })),
      stillOpen: findings.filter((f) => prevIds.has(f.id)).map((f) => f.ref),
      new: findings.filter((f) => !prevIds.has(f.id)).map((f) => f.ref),
    };
    for (const f of findings) f.retest = prevIds.has(f.id) ? 'still-open' : 'new';
  }

  const meta = {
    tool: `${TOOL_NAME} ${VERSION}`,
    schemaVersion: ASSESSMENT_SCHEMA_VERSION,
    date,
    kind: scan.meta.kind === 'local' ? 'local' : 'server',
    target: scan.meta.kind === 'local' ? (review.client?.system || 'AI tools on this computer') : scan.meta.target,
    client: { name: review.client?.name || '', system: review.client?.system || '', contact: review.client?.contact || '' },
    assessor: { firm: review.assessor?.firm || '', analyst: review.assessor?.analyst || '', email: review.assessor?.email || '', website: review.assessor?.website || '', ...brandOf(review.assessor, warn) },
    classification: review.classification || 'Confidential',
    summary: review.summary || null,
    scan: {
      reportId: scan.meta.reportId,
      sha256: scan.meta.contentSha256,
      verified: verified.ok,
      tool: scan.meta.tool,
      startedAt: scan.meta.startedAt,
      finishedAt: scan.meta.finishedAt,
      score: scan.score ? { grade: scan.score.grade, value: scan.score.value } : null,
      active: Boolean(scan.meta.active),
      connected: Boolean(scan.meta.connected),
      inventory: scan.meta.inventory || null,
      skills: Array.isArray(scan.meta.skills) ? scan.meta.skills.length : (scan.meta.skills?.count ?? null),
      ruleFiles: Array.isArray(scan.meta.ruleFiles) ? scan.meta.ruleFiles.length : null,
      serverInfo: scan.meta.serverInfo || null,
      profile: scan.meta.profile || null,
    },
    testsRun: ran,
    flagsReviewed: scan.results.filter((r) => FLAGGED.has(r.status)).length,
  };

  const doc = { kind: 'mcpready-assessment', meta, overall, counts, findings, ruledOut, accepted, passed, notTested, owasp, comparison, issues, scan };
  return stamp(doc);
}

function digestOf(doc) {
  const copy = JSON.parse(JSON.stringify(doc));
  delete copy.meta.assessmentId;
  delete copy.meta.sha256;
  delete copy.signature; // a signature covers the fingerprint; it is not part of it
  return createHash('sha256').update(stableStringify(copy)).digest('hex');
}

function stamp(doc) {
  const d = digestOf(doc);
  doc.meta.sha256 = d;
  doc.meta.assessmentId = `MA-${d.slice(0, 12).toUpperCase()}`;
  return doc;
}

export function isAssessment(doc) {
  return doc?.kind === 'mcpready-assessment';
}

// The assessment carries its scan, so one file proves both were unaltered.
export function verifyAssessment(doc) {
  if (!doc?.meta?.sha256) return { ok: false, reason: 'assessment has no fingerprint' };
  if (digestOf(doc) !== doc.meta.sha256) return { ok: false, reason: 'assessment content does not match its fingerprint' };
  const s = verifyReport(doc.scan);
  if (!s.ok) return { ok: false, reason: `embedded scan: ${s.reason}` };
  return { ok: true };
}

export const errorsIn = (doc) => doc.issues.filter((i) => i.level === 'error');
