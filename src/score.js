import { SEVERITY_WEIGHT } from './checks/registry.js';

// Weighted score: a pass earns the check's weight, a warning half of it,
// a failure nothing. Info and skipped checks are left out. Any failed
// high-severity check caps the grade at C, however high the score.
export function score(results) {
  let total = 0;
  let earned = 0;
  const counts = { pass: 0, warn: 0, fail: 0, info: 0, skip: 0, accepted: 0 };
  let highFail = false;
  for (const r of results) {
    counts[r.status] = (counts[r.status] || 0) + 1;
    // An accepted risk is still a risk: the grade uses the status before acceptance.
    const st = r.status === 'accepted' ? r.originalStatus : r.status;
    const w = SEVERITY_WEIGHT[r.severity] ?? 0;
    if (!w || st === 'skip' || st === 'info') continue;
    total += w;
    if (st === 'pass') earned += w;
    else if (st === 'warn') earned += w / 2;
    if (st === 'fail' && r.severity === 'high') highFail = true;
  }
  if (!total) return { value: null, grade: 'N/A', counts, capped: false };
  const value = Math.round((100 * earned) / total);
  let grade = value >= 90 ? 'A' : value >= 80 ? 'B' : value >= 70 ? 'C' : value >= 60 ? 'D' : 'F';
  const capped = highFail && (grade === 'A' || grade === 'B');
  if (capped) grade = 'C';
  return { value, grade, counts, capped };
}

const ORDER = ['info', 'low', 'medium', 'high'];
export function exitCodeFor(results, failOn) {
  if (failOn === 'none') return 0;
  const min = ORDER.indexOf(failOn);
  return results.some((r) => r.status === 'fail' && ORDER.indexOf(r.severity) >= min) ? 1 : 0;
}
