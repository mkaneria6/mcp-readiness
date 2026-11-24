// Compare a report with an earlier one (--baseline previous.json) so a
// reviewer sees what changed since the last approval: new findings,
// resolved findings and the grade trend.

import { readFileSync } from 'node:fs';

function findingKeys(results) {
  const keys = new Map();
  for (const r of results || []) {
    const status = r.status === 'accepted' ? r.originalStatus : r.status;
    if (status !== 'fail' && status !== 'warn') continue;
    const items = r.details?.length ? r.details : [r.message];
    for (const d of items) keys.set(`${r.id}|${d}`, { id: r.id, title: r.title, severity: r.severity, status, detail: d });
  }
  return keys;
}

export function loadBaseline(path) {
  let doc;
  try { doc = JSON.parse(readFileSync(path, 'utf8')); } catch (e) { throw new Error(`Could not read baseline ${path}: ${e.message}`); }
  if (!doc?.results || !doc?.meta) throw new Error(`Baseline ${path} is not a JSON report from mcpready (run with --format json --output ${path}).`);
  return doc;
}

export function compareWithBaseline(report, baseline, path) {
  const before = findingKeys(baseline.results);
  const after = findingKeys(report.results);
  const newFindings = [...after].filter(([k]) => !before.has(k)).map(([, v]) => v);
  const resolved = [...before].filter(([k]) => !after.has(k)).map(([, v]) => v);
  const sameTarget = (baseline.meta.target || '') === (report.meta.target || '');
  report.diff = {
    baselineFile: path,
    baselineReportId: baseline.meta.reportId || null,
    baselineDate: baseline.meta.finishedAt || baseline.meta.startedAt || null,
    baselineScanner: baseline.meta.tool || null,
    sameTarget,
    gradeFrom: baseline.score?.grade ?? null,
    gradeTo: report.score.grade,
    scoreFrom: baseline.score?.value ?? null,
    scoreTo: report.score.value,
    newFindings,
    resolved,
    unchanged: [...after].filter(([k]) => before.has(k)).length,
  };
  return report.diff;
}
