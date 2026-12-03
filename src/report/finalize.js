// Stamp a report with a schema version and a content fingerprint, so a
// reviewer can tell whether a shared report was edited after it was made.

import { createHash } from 'node:crypto';
import { stableStringify } from '../lock.js';

export const REPORT_SCHEMA_VERSION = '1.1';

export function finalizeReport(report) {
  report.meta.schemaVersion = REPORT_SCHEMA_VERSION;
  delete report.meta.reportId;
  delete report.meta.contentSha256;
  // Hash what a reader of the JSON file will see (undefined values vanish in JSON).
  const content = JSON.parse(JSON.stringify({ meta: report.meta, results: report.results, score: report.score, gate: report.gate ?? null, diff: report.diff ?? null, notes: report.notes ?? [] }));
  const digest = createHash('sha256').update(stableStringify(content)).digest('hex');
  report.meta.contentSha256 = digest;
  report.meta.reportId = `MR-${digest.slice(0, 12).toUpperCase()}`;
  return report;
}

// Recompute and compare; true when the report has not been altered.
export function verifyReport(report) {
  const claimed = report.meta?.contentSha256;
  if (!claimed) return { ok: false, reason: 'report has no fingerprint' };
  const copy = JSON.parse(JSON.stringify(report));
  delete copy.meta.reportId;
  delete copy.meta.contentSha256;
  const digest = createHash('sha256').update(stableStringify({ meta: copy.meta, results: copy.results, score: copy.score, gate: copy.gate ?? null, diff: copy.diff ?? null, notes: copy.notes ?? [] })).digest('hex');
  return digest === claimed ? { ok: true } : { ok: false, reason: 'content does not match its fingerprint' };
}
