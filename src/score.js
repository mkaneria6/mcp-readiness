import { SEVERITY_WEIGHT } from './checks/registry.js';
import { TYPES, TYPE_ORDER } from './checks/types.js';

// Weighted score. A check's weight is its severity weight (high 10, medium 5,
// low 2) times its type weight (vulnerability 1, conformance 0.6, hardening 0.3),
// so a leaked credential counts for far more than a missing security.txt.
// A pass earns the full weight, a warning half, a failure nothing. Info and
// skipped checks are left out.
//
// Caps: an open high-severity vulnerability limits the grade to C; any other
// failed vulnerability limits it to B. Conformance and hardening never cap.
export function score(results) {
  let total = 0;
  let earned = 0;
  const counts = { pass: 0, warn: 0, fail: 0, info: 0, skip: 0, accepted: 0 };
  const open = Object.fromEntries(TYPE_ORDER.map((t) => [t, { fail: 0, warn: 0, high: 0 }]));
  let cap = null;
  for (const r of results) {
    counts[r.status] = (counts[r.status] || 0) + 1;
    const type = r.type || 'conformance';
    if (r.status === 'fail' || r.status === 'warn') {
      open[type][r.status] += 1;
      if (r.severity === 'high') open[type].high += 1;
    }
    // An accepted risk is still a risk: the grade uses the status before acceptance.
    const st = r.status === 'accepted' ? r.originalStatus : r.status;
    const w = (SEVERITY_WEIGHT[r.severity] ?? 0) * (TYPES[type]?.weight ?? 1);
    if (!w || st === 'skip' || st === 'info') continue;
    total += w;
    if (st === 'pass') earned += w;
    else if (st === 'warn') earned += w / 2;
    if (st === 'fail' && type === 'vulnerability') {
      if (r.severity === 'high') cap = 'C';
      else if (!cap) cap = 'B';
    }
  }
  const vulns = open.vulnerability.fail + open.vulnerability.warn;
  const verdict = vulns
    ? `${vulns} open ${vulns === 1 ? 'vulnerability' : 'vulnerabilities'}${open.vulnerability.high ? ` (${open.vulnerability.high} high)` : ''}`
    : 'No open vulnerabilities found by these checks';
  if (!total) return { value: null, grade: 'N/A', counts, open, verdict, capped: false };
  const value = Math.round((100 * earned) / total);
  let grade = value >= 90 ? 'A' : value >= 80 ? 'B' : value >= 70 ? 'C' : value >= 60 ? 'D' : 'F';
  const rank = 'ABCDF';
  const capped = Boolean(cap) && rank.indexOf(grade) < rank.indexOf(cap);
  if (capped) grade = cap;
  return { value, grade, counts, open, verdict, capped, cappedBy: capped ? cap : null };
}

// One line per type, for summaries: "2 vulnerabilities · 1 conformance gap · 3 hardening recommendations".
export function openSummary(score) {
  if (!score?.open) return '';
  return TYPE_ORDER.map((t) => {
    const n = score.open[t].fail + score.open[t].warn;
    const word = n === 1 ? TYPES[t].label.toLowerCase().replace(/^hardening$/, 'hardening recommendation') : TYPES[t].plural;
    return `${n} ${word}`;
  }).join(' · ');
}

// Most important first: severity weight times type weight, the same numbers the grade uses.
export function priority(r) {
  return (SEVERITY_WEIGHT[r.severity] ?? 0) * (TYPES[r.type]?.weight ?? 1);
}
export const byPriority = (a, b) => priority(b) - priority(a);

const ORDER = ['info', 'low', 'medium', 'high'];
export function exitCodeFor(results, failOn) {
  if (failOn === 'none') return 0;
  const min = ORDER.indexOf(failOn);
  return results.some((r) => r.status === 'fail' && ORDER.indexOf(r.severity) >= min) ? 1 : 0;
}
