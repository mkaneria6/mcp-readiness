// Approval gate. A policy file turns a scan into a decision a security
// team can sign off: which findings block approval, which risks have been
// accepted (by whom, why, until when), and which checks must have run.

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { CHECK_BY_ID } from './checks/registry.js';
import { parseJsonc } from './local/parse.js';
import { score } from './score.js';
import { isProfile, PROFILES } from './profiles.js';
import { TYPE_ORDER } from './checks/types.js';

const SEVERITIES = ['info', 'low', 'medium', 'high'];
const GRADES = ['F', 'D', 'C', 'B', 'A'];

export const STARTER_POLICY = {
  $schema: 'https://github.com/mkaneria6/mcp-readiness#policy-file',
  name: 'MCP server approval policy',
  description: 'Block approval on high-severity failures. Accepted risks need an owner, a reason and an expiry date.',
  blockOn: 'high',
  blockOnWarnings: false,
  minGrade: 'C',
  requireChecks: ['MCP-T01', 'MCP-A04', 'MCP-A08', 'MCP-L05', 'MCP-L06'],
  disabledChecks: [],
  acceptedRisks: [
    {
      check: 'MCP-A01',
      reason: 'Example: public, read-only documentation server; no user data. Delete this entry if it does not apply.',
      owner: 'security@example.com',
      approvedBy: 'Jane Doe, Head of Security',
      expires: '2027-06-30',
    },
  ],
};

// Written as commented JSON (mcpready reads comments). The example acceptance is commented out
// so a policy saved without edits never accepts a risk by accident.
export const STARTER_POLICY_TEXT = `{
  // MCP server approval policy. Use it with: mcpready scan <url> --policy <this file>
  "name": "MCP server approval policy",
  "description": "What an MCP server must show before it is connected to company data.",

  // How the server will be deployed. Decides which checks apply:
  // standard, public (open, read-only, no user data), internal, enterprise (handles customer or company data) or dev.
  "profile": "enterprise",

  // Block approval on a failed check at this severity or above: high, medium, low, info or none.
  "blockOn": "high",
  // Which kinds of finding can block: vulnerability, conformance (MCP and OAuth requirements) and hardening.
  "blockTypes": ["vulnerability", "conformance"],
  // Also block on warnings at that severity.
  "blockOnWarnings": false,

  // The grade must be at least this (A to F).
  "minGrade": "C",

  // These checks must run and pass. A check that was skipped counts as not passed.
  // MCP-A04 and MCP-A08 only run on servers that use OAuth; remove them for public, open servers.
  "requireChecks": ["MCP-T01", "MCP-A04", "MCP-A08", "MCP-L05", "MCP-L06"],

  // Checks that do not apply to you. Each needs a reason, which the report shows.
  // Example: { "check": "MCP-O01", "reason": "Security contact is published in our vendor portal" }
  "disabledChecks": [],

  // Risks you have decided to accept for now. Each needs a reason, an owner and an expiry date.
  // An expired acceptance stops applying and the report says so. Add "match" to cover one finding only.
  "acceptedRisks": [
    // {
    //   "check": "MCP-A01",
    //   "reason": "Public, read-only documentation server; no user data.",
    //   "owner": "security@example.com",
    //   "approvedBy": "Name, role",
    //   "expires": "2027-06-30"
    // }
  ]
}
`;

export function writeStarterPolicy(path) {
  if (existsSync(path)) throw new Error(`${path} already exists; not overwriting it.`);
  writeFileSync(path, STARTER_POLICY_TEXT);
}

export function loadPolicy(path) {
  let doc;
  try { doc = parseJsonc(readFileSync(path, 'utf8')); } catch (e) { throw new Error(`Could not read policy ${path}: ${e.message}`); }
  const problems = validatePolicy(doc);
  if (problems.length) throw new Error(`Policy ${path} is invalid:\n  - ${problems.join('\n  - ')}`);
  return { ...doc, path };
}

export function validatePolicy(p) {
  const out = [];
  if (!p || typeof p !== 'object' || Array.isArray(p)) return ['policy must be a JSON object'];
  if (p.blockOn !== undefined && !SEVERITIES.includes(p.blockOn) && p.blockOn !== 'none') out.push(`blockOn must be one of ${SEVERITIES.join(', ')} or none`);
  if (p.minGrade !== undefined && !GRADES.includes(p.minGrade)) out.push('minGrade must be A, B, C, D or F');
  if (p.profile !== undefined && !isProfile(p.profile)) out.push(`profile must be one of ${Object.keys(PROFILES).join(', ')}`);
  if (p.blockTypes !== undefined && (!Array.isArray(p.blockTypes) || !p.blockTypes.length || p.blockTypes.some((t) => !TYPE_ORDER.includes(t)))) out.push(`blockTypes must be a list of ${TYPE_ORDER.join(', ')}`);
  for (const key of ['requireChecks', 'disabledChecks', 'acceptedRisks']) {
    if (p[key] !== undefined && !Array.isArray(p[key])) out.push(`${key} must be a list`);
  }
  for (const id of [...(p.requireChecks || []), ...(p.disabledChecks || []).map((d) => (typeof d === 'string' ? d : d?.check))]) {
    if (!CHECK_BY_ID[id]) out.push(`unknown check id "${id}"`);
  }
  (p.acceptedRisks || []).forEach((a, i) => {
    const where = `acceptedRisks[${i}]`;
    if (!a || typeof a !== 'object') { out.push(`${where} must be an object`); return; }
    if (!CHECK_BY_ID[a.check]) out.push(`${where}.check "${a.check}" is not a known check id`);
    if (!a.reason || String(a.reason).trim().length < 10) out.push(`${where}.reason must explain the decision (10+ characters)`);
    if (!a.owner) out.push(`${where}.owner is required`);
    if (!a.expires || !/^\d{4}-\d{2}-\d{2}$/.test(a.expires) || Number.isNaN(Date.parse(a.expires))) out.push(`${where}.expires must be a date like 2027-06-30`);
  });
  return out;
}

function matches(result, acceptance) {
  if (acceptance.check !== result.id) return false;
  if (!acceptance.match) return true;
  const hay = [result.message, ...result.details].join('\n');
  return hay.includes(acceptance.match);
}

// Applies the policy to a report in place and returns the gate decision.
export function applyPolicy(report, policy, now = new Date()) {
  const today = now.toISOString().slice(0, 10);
  const disabled = new Map((policy.disabledChecks || []).map((d) => (typeof d === 'string' ? [d, null] : [d.check, d.reason || null])));
  const accepted = [];
  const expired = [];
  for (const r of report.results) {
    if (disabled.has(r.id) && r.status !== 'skip') {
      r.originalStatus = r.status;
      r.status = 'skip';
      r.message = `Disabled by policy${disabled.get(r.id) ? `: ${disabled.get(r.id)}` : ''}. (Result was: ${r.originalStatus}: ${r.message})`;
      continue;
    }
    if (r.status !== 'fail' && r.status !== 'warn') continue;
    for (const a of policy.acceptedRisks || []) {
      if (!matches(r, a)) continue;
      const entry = { check: r.id, title: r.title, severity: r.severity, status: r.status, reason: a.reason, owner: a.owner, approvedBy: a.approvedBy || null, expires: a.expires, match: a.match || null };
      if (a.expires < today) {
        expired.push(entry);
        r.acceptanceExpired = entry;
        continue;
      }
      accepted.push(entry);
      r.originalStatus = r.status;
      r.status = 'accepted';
      r.acceptance = entry;
      break;
    }
  }

  report.score = score(report.results); // disabled checks no longer count
  if (report.diff) {
    report.diff.gradeTo = report.score.grade;
    report.diff.scoreTo = report.score.value;
  }

  const reasons = [];
  const blockOn = policy.blockOn || 'high';
  if (blockOn !== 'none') {
    const min = SEVERITIES.indexOf(blockOn);
    const types = policy.blockTypes || TYPE_ORDER;
    for (const r of report.results) {
      const blocking = (r.status === 'fail' || (policy.blockOnWarnings && r.status === 'warn')) && SEVERITIES.indexOf(r.severity) >= min && types.includes(r.type);
      if (blocking) reasons.push(`${r.id} ${r.status === 'fail' ? 'failed' : 'warned'} (${r.severity} ${r.type}): ${r.title}${r.acceptanceExpired ? ` — risk acceptance expired ${r.acceptanceExpired.expires}` : ''}`);
    }
  }
  for (const id of policy.requireChecks || []) {
    const r = report.results.find((x) => x.id === id);
    if (!r) reasons.push(`${id} is required but this kind of scan does not run it`);
    else if (r.status === 'skip') reasons.push(`${id} is required but was skipped: ${r.message}`);
    else if (r.status !== 'pass' && r.status !== 'accepted' && r.status !== 'info' && !reasons.some((x) => x.startsWith(`${id} `))) reasons.push(`${id} is required and did not pass (${r.status})`);
  }
  if (policy.minGrade && report.score.grade !== 'N/A' && GRADES.indexOf(report.score.grade) < GRADES.indexOf(policy.minGrade)) {
    reasons.push(`Grade ${report.score.grade} is below the minimum ${policy.minGrade}`);
  }
  if (policy.blockNewFindings && report.diff?.newFindings?.length) {
    reasons.push(`${report.diff.newFindings.length} new finding(s) since the baseline report`);
  }

  report.gate = {
    policy: policy.name || policy.path,
    policyFile: policy.path,
    decision: reasons.length ? 'FAIL' : 'PASS',
    reasons,
    accepted,
    expired,
    evaluatedAt: now.toISOString(),
  };
  return report.gate;
}
