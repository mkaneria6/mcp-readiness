// `mcpready init-review` and `mcpready assess`: from a scan to a client report.

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { assess, loadReview, starterReview, isAssessment, errorsIn } from './review.js';
import { renderAssessmentHtml } from '../report/assessment-html.js';
import { maybeSign } from '../cli-trust.js';

function readJson(file, what) {
  let text;
  try { text = readFileSync(file, 'utf8'); } catch (e) { throw new Error(`could not read ${what} ${file}: ${e.code === 'ENOENT' ? 'no such file' : e.message}`); }
  try { return JSON.parse(text); } catch (e) { throw new Error(`${what} ${file} is not valid JSON: ${e.message}`); }
}

function readScan(file) {
  const doc = readJson(file, 'scan report');
  if (isAssessment(doc)) throw new Error(`${file} is an assessment, not a scan. Pass the scan JSON (mcpready scan/local --format json).`);
  if (!Array.isArray(doc.results) || !doc.meta) throw new Error(`${file} is not an mcpready JSON report. Create one with --format json or --report json:<file>.`);
  return doc;
}

export function initReviewCommand(positionals, out, err) {
  const [, scanFile, target = 'mcpready.review.json'] = positionals;
  if (!scanFile) { err('Usage: mcpready init-review <scan.json> [review.json]\n'); return 2; }
  if (existsSync(target)) { err(`mcpready: ${target} already exists; not overwriting it.\n`); return 2; }
  let scan;
  try { scan = readScan(scanFile); } catch (e) { err(`mcpready: ${e.message}\n`); return 2; }
  const review = starterReview(scan);
  writeFileSync(target, `${JSON.stringify(review, null, 2)}\n`);
  const n = Object.keys(review.findings).length;
  out(`Wrote ${target} with ${n} flagged check${n === 1 ? '' : 's'} to review.\nFill in client, assessor and a verdict for each finding, then run:\n  mcpready assess ${scanFile} --review ${target} --output report.html --report json:assessment.json\n`);
  return 0;
}

export function assessCommand(positionals, o, out, err) {
  const scanFile = positionals[1];
  if (!scanFile || !o.review) { err('Usage: mcpready assess <scan.json> --review <review.json> [--output report.html] [--report json:assessment.json] [--previous old-assessment.json] [--draft]\n'); return 2; }
  const format = o.format || 'html';
  if (!['html', 'json'].includes(format)) { err(`mcpready assess writes html or json (got --format ${format}).\n`); return 2; }
  const extra = [];
  for (const spec of o.report || []) {
    const i = spec.indexOf(':');
    const fmt = spec.slice(0, i);
    if (!['html', 'json'].includes(fmt) || !spec.slice(i + 1)) { err(`Bad --report "${spec}" for assess (expected html:<file> or json:<file>).\n`); return 2; }
    extra.push({ format: fmt, file: spec.slice(i + 1) });
  }

  let doc;
  try {
    const scan = readScan(scanFile);
    let reviewText;
    try { reviewText = readFileSync(o.review, 'utf8'); } catch (e) { throw new Error(`could not read review ${o.review}: ${e.code === 'ENOENT' ? 'no such file (create one with mcpready init-review)' : e.message}`); }
    const review = loadReview(reviewText, o.review);
    const previous = o.previous ? readJson(o.previous, 'previous assessment') : null;
    if (previous && !isAssessment(previous)) throw new Error(`${o.previous} is not an assessment JSON (make one with --report json:assessment.json).`);
    doc = assess(scan, review, { previous });
  } catch (e) { err(`mcpready: ${e.message}\n`); return 2; }

  const errors = errorsIn(doc);
  for (const i of doc.issues) err(`  ${i.level === 'error' ? '✖' : '▲'} ${i.message}\n`);
  if (errors.length && !o.draft) {
    err(`\nmcpready: the report is not ready to send (${errors.length} problem${errors.length === 1 ? '' : 's'} above). Fix the review file, or pass --draft to render a watermarked draft.\n`);
    return 1;
  }

  if (o['sign-key']) {
    if (errors.length) { err('\nmcpready: a draft cannot be signed. Fix the review first, then sign the final report.\n'); return 1; }
    try { maybeSign(doc, o); } catch (e) { err(`mcpready: ${e.message}\n`); return 2; }
  }
  const render = (fmt) => (fmt === 'json' ? JSON.stringify(doc, null, 2) : renderAssessmentHtml(doc));
  for (const r of extra) writeFileSync(r.file, `${render(r.format)}\n`);
  if (o.output) writeFileSync(o.output, `${render(format)}\n`);
  else out(`${render(format)}\n`);

  const c = doc.counts;
  const where = [o.output, ...extra.map((r) => r.file)].filter(Boolean);
  err(`\n  ${errors.length ? 'DRAFT ' : ''}${doc.meta.assessmentId}  overall risk ${doc.overall}  ·  ${doc.findings.length} confirmed (${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low)  ·  ${doc.ruledOut.filter((r) => !r.partial).length} ruled out  ·  ${doc.accepted.length} accepted\n${where.length ? `  Written to ${where.join(', ')}\n` : ''}`);
  return 0;
}
