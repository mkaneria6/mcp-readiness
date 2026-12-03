import { CATEGORY_ORDER } from '../checks/registry.js';
import { openSummary, byPriority } from '../score.js';
import { describeSignature } from '../sign.js';

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const useColor = () => process.stdout.isTTY && !process.env.NO_COLOR && process.env.TERM !== 'dumb';

export function renderTerminal(report, { verbose = false, color = useColor() } = {}) {
  const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const bold = (s) => c('1', s);
  const dim = (s) => c('2', s);
  const sym = {
    pass: c('32', '✔'), fail: c('31', '✖'), warn: c('33', '▲'), info: c('36', 'ℹ'), skip: dim('–'), accepted: c('35', '◆'),
  };
  const sevTag = { high: c('31', 'HIGH'), medium: c('33', 'MED '), low: c('36', 'LOW '), info: dim('INFO') };
  const typeTag = { vulnerability: c('31', 'vulnerability'), conformance: c('33', 'conformance'), hardening: dim('hardening') };
  const { meta, results, score, notes } = report;
  const out = [];

  out.push('');
  out.push(bold(`  ${meta.tool}  ·  ${meta.kind === 'local' ? 'MCP security check of the AI tools on this computer' : 'MCP server readiness scan'}`));
  if (meta.target && meta.kind !== 'local') out.push(`  Target    ${meta.target}`);
  if (meta.repo) out.push(`  Repo      ${meta.repo}`);
  if (meta.mode) {
    const name = meta.serverInfo?.name ? `${meta.serverInfo.name}${meta.serverInfo.version ? ` ${meta.serverInfo.version}` : ''}` : 'unnamed server';
    const surface = meta.promptCount !== undefined
      ? `${plural(meta.toolCount ?? 0, 'tool')}, ${plural(meta.promptCount, 'prompt')}, ${plural(meta.resourceCount, 'resource')}, ${plural(meta.resourceTemplateCount, 'template')}`
      : plural(meta.toolCount ?? 0, 'tool');
    out.push(`  Server    ${name}  ·  protocol ${meta.protocolVersion} (${meta.mode === 'modern' ? 'stateless' : 'legacy handshake'})  ·  ${surface}`);
  }
  if (meta.kind === 'local') {
    out.push(`  Scope     ${plural(meta.serverCount, 'MCP server')} in ${plural(meta.fileCount, 'config file')} across ${plural(meta.clientCount, 'AI tool')}${meta.project ? `  ·  project ${meta.project}` : ''}`);
    out.push(`  Privacy   ${meta.connected ? c('33', '--connect: servers were started/contacted to read their tools, prompts and resources') : 'nothing left this computer'}`);
    if (meta.inventory?.length) {
      out.push('');
      out.push(bold('  Inventory'));
      for (const f of meta.inventory) {
        const scope = f.scope === 'user' ? '' : dim(` (${f.scope})`);
        out.push(`  ${f.client}${scope}  ${dim(f.file)}`);
        if (f.error) out.push(c('33', `      could not parse: ${f.error}`));
        for (const s of f.servers.slice(0, verbose ? 100 : 12)) {
          out.push(`      ${s.disabled ? dim('○') : '●'} ${s.name}${s.origin && s.origin !== 'user scope' ? dim(` · ${s.origin}`) : ''}  ${dim(`${s.transport}: ${String(s.target).length > 70 ? `${String(s.target).slice(0, 69)}…` : s.target}`)}`);
        }
        if (!verbose && f.servers.length > 12) out.push(dim(`      …and ${f.servers.length - 12} more (use --verbose)`));
        if (!f.servers.length && !f.error) out.push(dim('      no servers'));
      }
      if (meta.skills?.length) out.push(`  Skills  ${dim(meta.skills.slice(0, 8).map((s) => s.name).join(', ') + (meta.skills.length > 8 ? `, …(${meta.skills.length})` : ''))}`);
      if (meta.ruleFiles?.length) {
        const tools = [...new Set(meta.ruleFiles.map((f) => f.tool))];
        out.push(`  Rules   ${dim(`${plural(meta.ruleFiles.length, 'AI rule file')} (${tools.slice(0, 6).join(', ')}${tools.length > 6 ? ', …' : ''})`)}`);
      }
    } else {
      out.push(dim('  No MCP config files found for the supported AI tools.'));
    }
  } else {
    out.push(`  Mode      ${meta.active ? c('33', 'passive + active tests') : 'passive (no attack traffic)'}`);
    if (meta.profile) out.push(`  Profile   ${meta.profile.name}${dim(` · ${meta.profile.description}`)}`);
    if (meta.contactedHosts) out.push(`  Network   ${meta.contactedHosts.length ? `contacted only ${meta.contactedHosts.join(', ')}` : 'no network requests (stdio)'}`);
  }

  for (const cat of CATEGORY_ORDER) {
    const rows = results.filter((r) => r.category === cat);
    if (!rows.length) continue;
    if (!verbose && rows.every((r) => r.status === 'skip')) continue;
    out.push('');
    out.push(bold(`  ${cat}`));
    for (const r of rows) {
      if (!verbose && r.status === 'skip') continue;
      const open = r.status === 'fail' || r.status === 'warn' || r.status === 'accepted';
      const line = `  ${sym[r.status]} ${dim(r.id)} ${sevTag[r.severity]}  ${r.title}${open ? `  ${typeTag[r.type] || ''}` : ''}`;
      out.push(line);
      if (r.status !== 'pass' || verbose) out.push(`      ${r.status === 'skip' ? dim(r.message) : r.message}${(r.status === 'fail' || r.status === 'warn') && r.confidence !== 'high' ? dim(`  (confidence: ${r.confidence})`) : ''}`);
      if (r.acceptance) out.push(c('35', `      Risk accepted by ${r.acceptance.approvedBy || r.acceptance.owner} until ${r.acceptance.expires}: ${r.acceptance.reason}`));
      if (r.acceptanceExpired) out.push(c('33', `      Risk acceptance expired ${r.acceptanceExpired.expires} (owner ${r.acceptanceExpired.owner}); it no longer applies.`));
      const shown = r.status === 'pass' && !verbose ? [] : r.details.slice(0, verbose ? 50 : 5);
      for (const d of shown) out.push(dim(`        · ${d}`));
      if (!verbose && r.status !== 'pass' && r.details.length > 5) out.push(dim(`        · …and ${r.details.length - 5} more (use --verbose)`));
    }
  }

  const fails = results.filter((r) => r.status === 'fail');
  const warns = results.filter((r) => r.status === 'warn');
  out.push('');
  out.push(bold('  Result'));
  const gradeColor = { A: '32', B: '32', C: '33', D: '31', F: '31' }[score.grade] || '0';
  out.push(`  Readiness grade ${c(`1;${gradeColor}`, score.grade)}${score.value !== null ? `  (${score.value}/100)` : ''}${score.capped ? dim(`  · capped at ${score.cappedBy} by ${score.cappedBy === 'C' ? 'a high-severity vulnerability' : 'an open vulnerability'}`) : ''}`);
  if (score.open) {
    out.push(`  ${score.open.vulnerability.fail + score.open.vulnerability.warn ? c('31', score.verdict) : c('32', score.verdict)}`);
    out.push(`  ${openSummary(score)}`);
  }
  out.push(`  ${c('32', `${score.counts.pass} passed`)}  ${c('33', `${score.counts.warn} warnings`)}  ${c('31', `${score.counts.fail} failed`)}${score.counts.accepted ? `  ${c('35', `${score.counts.accepted} accepted`)}` : ''}  ${dim(`${score.counts.info} info · ${score.counts.skip} skipped`)}`);
  const { gate, diff } = report;
  if (diff) {
    out.push('');
    out.push(bold('  Since the baseline'));
    out.push(`  ${diff.baselineReportId || diff.baselineFile}${diff.baselineDate ? ` (${diff.baselineDate.slice(0, 10)})` : ''}: grade ${diff.gradeFrom} → ${diff.gradeTo}  ·  ${c(diff.newFindings.length ? '31' : '32', `${diff.newFindings.length} new`)}  ·  ${c('32', `${diff.resolved.length} resolved`)}  ·  ${diff.unchanged} unchanged${diff.sameTarget ? '' : c('33', '  ·  different target')}`);
    for (const f of diff.newFindings.slice(0, 5)) out.push(`  ${c('31', '+')} ${f.id} ${dim(f.detail.slice(0, 110))}`);
    for (const f of diff.resolved.slice(0, 3)) out.push(`  ${c('32', '−')} ${f.id} ${dim(f.detail.slice(0, 110))}`);
  }
  if (gate) {
    out.push('');
    out.push(`  ${bold('Policy decision')}  ${gate.decision === 'PASS' ? c('1;32', 'PASS') : c('1;31', 'FAIL')}  ${dim(gate.policy)}`);
    for (const r of gate.reasons.slice(0, 8)) out.push(`  ${c('31', '·')} ${r}`);
    if (gate.reasons.length > 8) out.push(dim(`  · …and ${gate.reasons.length - 8} more`));
    if (gate.accepted.length) out.push(c('35', `  ${gate.accepted.length} accepted risk(s) on record; see the HTML report for the register.`));
  }

  const top = [...fails.sort(byPriority), ...warns.sort(byPriority)].slice(0, 5);
  if (top.length) {
    out.push('');
    out.push(bold('  Fix first'));
    top.forEach((r, i) => {
      out.push(`  ${i + 1}. ${r.title} ${dim(`(${r.id}, ${r.severity} ${r.type})`)}`);
      out.push(`     ${r.fix}`);
      out.push(dim(`     ${r.ref}`));
    });
  }
  for (const n of notes) {
    out.push('');
    out.push(`  ${c('36', 'Note')}  ${n}`);
  }
  if (meta.kind === 'local' && (fails.length || warns.length)) {
    out.push('');
    out.push(`  ${c('36', 'Share')}  mcpready local --format slack | ${process.platform === 'win32' ? 'clip' : process.platform === 'darwin' ? 'pbcopy' : 'xclip -sel clip'}   ${dim('(secrets are masked)')}`);
  }
  out.push('');
  if (meta.reportId) out.push(dim(`  Report ${meta.reportId}  ·  ${meta.finishedAt}`));
  if (report.signature) out.push(c('32', `  ${describeSignature(report.signature)}`));
  out.push(dim('  Results describe the tests run at the time shown; they are not a guarantee that no vulnerabilities exist.'));
  out.push('');
  return out.join('\n');
}

