// CLI commands for signing, verifying and fleet roll-ups:
//   mcpready keygen [name]
//   mcpready sign <file.json> --sign-key <key>
//   mcpready verify <file.json> [--public-key <key.pub>]
//   mcpready merge <reports or folders…> [--approved list.json]

import { readFileSync, writeFileSync } from 'node:fs';
import { generateSigningKey, loadPrivateKey, loadPublicKey, signDocument, verifySignature, describeSignature, subjectOf } from './sign.js';
import { verifyReport } from './report/finalize.js';
import { isAssessment, verifyAssessment, errorsIn } from './assess/review.js';
import { expandInputs, loadApproved, mergeReports, isFleet, verifyFleet } from './fleet/merge.js';
import { renderFleetHtml, renderFleetTerminal } from './report/fleet-html.js';

function readJson(file) {
  try { return JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new Error(`could not read ${file}: ${e.code === 'ENOENT' ? 'no such file' : e.message}`); }
}

function fingerprintOf(doc) {
  if (isAssessment(doc)) return { ...verifyAssessment(doc), what: `${doc.meta?.assessmentId || 'assessment'}: assessment and its scan ${doc.scan?.meta?.reportId || ''}` };
  if (isFleet(doc)) return { ...verifyFleet(doc), what: `${doc.meta?.fleetId || 'fleet report'}: fleet report` };
  return { ...verifyReport(doc), what: `${doc.meta?.reportId || 'report'}: content` };
}

// Signs in place after the caller has fingerprinted the document.
export function maybeSign(doc, o) {
  if (!o['sign-key']) return null;
  signDocument(doc, loadPrivateKey(o['sign-key']), { signer: o.signer });
  return doc.signature;
}

export function keygenCommand(positionals, out, err) {
  const base = positionals[1] || 'mcpready-signing';
  try {
    const k = generateSigningKey(base);
    out(`Created an Ed25519 signing key ${k.keyId}
  ${k.privateFile}  private: keep it secret (mode 600; store it in a password manager or vault)
  ${k.publicFile}  public: give this to clients so they can check your reports

Sign while you scan:   mcpready local --format json --output scan.json --sign-key ${k.privateFile} --signer "Your firm"
Sign a finished file:  mcpready sign assessment.json --sign-key ${k.privateFile}
Clients check it with: mcpready verify assessment.json --public-key ${k.publicFile}
`);
    return 0;
  } catch (e) { err(`mcpready: ${e.message}\n`); return 2; }
}

export function signCommand(positionals, o, out, err) {
  const file = positionals[1];
  if (!file || !o['sign-key']) { err('Usage: mcpready sign <report.json | assessment.json | fleet.json> --sign-key <key> [--signer "Name"] [--output signed.json]\n'); return 2; }
  try {
    const doc = readJson(file);
    const fp = fingerprintOf(doc);
    if (!fp.ok) { err(`mcpready: not signing ${file}: ${fp.reason}. Only an unaltered report can be signed.\n`); return 1; }
    if (isAssessment(doc) && errorsIn(doc).length) { err(`mcpready: not signing ${file}: it is a draft assessment (${errorsIn(doc).length} problem${errorsIn(doc).length === 1 ? '' : 's'} in the review). Fix the review, run mcpready assess again, then sign the final report.\n`); return 1; }
    if (doc.signature) err(`mcpready: replacing the existing signature (${describeSignature(doc.signature)}).\n`);
    delete doc.signature;
    maybeSign(doc, o);
    const target = o.output || file;
    writeFileSync(target, `${JSON.stringify(doc, null, 2)}\n`);
    out(`${describeSignature(doc.signature)}\n  ${subjectOf(doc).id} → ${target}\n`);
    return 0;
  } catch (e) { err(`mcpready: ${e.message}\n`); return 2; }
}

export function verifyCommand(positionals, o, out, err) {
  const file = positionals[1];
  if (!file) { err('Usage: mcpready verify <file.json> [--public-key <signer.pub>]\n'); return 2; }
  let doc;
  let trusted = null;
  try {
    doc = readJson(file);
    if (o['public-key']) trusted = loadPublicKey(o['public-key']);
  } catch (e) { err(`mcpready: ${e.message}\n`); return 2; }
  const fp = fingerprintOf(doc);
  out(fp.ok ? `OK  ${fp.what} match${fp.what.includes(' and ') ? '' : 'es'} the fingerprint.\n` : `MISMATCH  ${fp.what.split(':')[0]}: ${fp.reason}.\n`);
  const sig = verifySignature(doc, { trusted });
  if (sig.signed) {
    if (!sig.ok) out(`BAD SIGNATURE  ${sig.reason}.\n`);
    else if (sig.trusted) out(`SIGNED  ${describeSignature(doc.signature)} — matches the trusted key.\n`);
    else out(`SIGNED  ${describeSignature(doc.signature)}. The signature is valid, but who holds this key was not checked: pass --public-key <their .pub> to confirm it is theirs.\n`);
  } else if (trusted) out('NOT SIGNED  --public-key was given but the file carries no signature.\n');
  return fp.ok && sig.ok ? 0 : 1;
}

export function mergeCommand(positionals, o, out, err) {
  const inputs = positionals.slice(1);
  if (!inputs.length) { err('Usage: mcpready merge <local reports or folders…> [--approved approved.json] [--format terminal|json|html] [--output file]\n'); return 2; }
  const format = o.format || 'terminal';
  if (!['terminal', 'json', 'html'].includes(format)) { err(`mcpready merge writes terminal, json or html (got --format ${format}).\n`); return 2; }
  const extra = [];
  for (const spec of o.report || []) {
    const i = spec.indexOf(':');
    const fmt = spec.slice(0, i);
    if (!['html', 'json'].includes(fmt) || !spec.slice(i + 1)) { err(`Bad --report "${spec}" for merge (expected html:<file> or json:<file>).\n`); return 2; }
    extra.push({ format: fmt, file: spec.slice(i + 1) });
  }
  let fleet;
  try {
    const files = expandInputs(inputs);
    if (!files.length) throw new Error('no .json reports found in the given folders');
    const approved = o.approved ? loadApproved(readFileSync(o.approved, 'utf8'), o.approved) : null;
    const trusted = o['public-key'] ? loadPublicKey(o['public-key']) : null;
    fleet = mergeReports(files, { approved, trusted, allowUnverified: Boolean(o['allow-unverified']) });
    maybeSign(fleet, o);
  } catch (e) { err(`mcpready: ${e.message}\n`); return 2; }
  if (!fleet.summary.machines) { err(`mcpready: none of the ${fleet.meta.inputs} file(s) could be used:\n${fleet.meta.skipped.map((x) => `  ${x.file}: ${x.reason}`).join('\n')}\n`); return 1; }

  const opts = { preparedFor: o['prepared-for'], assessor: o.assessor };
  const render = (fmt) => (fmt === 'json' ? JSON.stringify(fleet, null, 2) : fmt === 'html' ? renderFleetHtml(fleet, opts) : renderFleetTerminal(fleet));
  for (const r of extra) writeFileSync(r.file, `${render(r.format)}\n`);
  if (o.output) {
    writeFileSync(o.output, `${render(format)}\n`);
    out(`${renderFleetTerminal(fleet)}\n  Written to ${[o.output, ...extra.map((r) => r.file)].join(', ')}\n\n`);
  } else out(`${render(format)}\n`);
  return 0;
}
