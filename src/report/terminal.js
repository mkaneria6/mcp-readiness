import { CATEGORY_ORDER } from '../checks/registry.js';

const useColor = () => process.stdout.isTTY && !process.env.NO_COLOR && process.env.TERM !== 'dumb';

export function renderTerminal(report, { verbose = false, color = useColor() } = {}) {
  const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
  const bold = (s) => c('1', s);
  const dim = (s) => c('2', s);
  const sym = {
    pass: c('32', '✔'), fail: c('31', '✖'), warn: c('33', '▲'), info: c('36', 'ℹ'), skip: dim('–'),
  };
  const sevTag = { high: c('31', 'HIGH'), medium: c('33', 'MED '), low: c('36', 'LOW '), info: dim('INFO') };
  const { meta, results, score, notes } = report;
  const out = [];

  out.push('');
  out.push(bold(`  ${meta.tool}  ·  MCP server readiness scan`));
  if (meta.target) out.push(`  Target    ${meta.target}`);
  if (meta.repo) out.push(`  Repo      ${meta.repo}`);
  if (meta.mode) {
    const name = meta.serverInfo?.name ? `${meta.serverInfo.name}${meta.serverInfo.version ? ` ${meta.serverInfo.version}` : ''}` : 'unnamed server';
    out.push(`  Server    ${name}  ·  protocol ${meta.protocolVersion} (${meta.mode === 'modern' ? 'stateless' : 'legacy handshake'})  ·  ${meta.toolCount ?? 0} tool(s)`);
  }
  out.push(`  Mode      ${meta.active ? c('33', 'passive + active tests') : 'passive (no attack traffic)'}`);

  for (const cat of CATEGORY_ORDER) {
    const rows = results.filter((r) => r.category === cat);
    if (!rows.length) continue;
    if (!verbose && rows.every((r) => r.status === 'skip')) continue;
    out.push('');
    out.push(bold(`  ${cat}`));
    for (const r of rows) {
      if (!verbose && r.status === 'skip') continue;
      const line = `  ${sym[r.status]} ${dim(r.id)} ${sevTag[r.severity]}  ${r.title}`;
      out.push(line);
      if (r.status !== 'pass' || verbose) out.push(`      ${r.status === 'skip' ? dim(r.message) : r.message}`);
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
  out.push(`  Readiness grade ${c(`1;${gradeColor}`, score.grade)}${score.value !== null ? `  (${score.value}/100)` : ''}${score.capped ? dim('  · capped at C by a high-severity failure') : ''}`);
  out.push(`  ${c('32', `${score.counts.pass} passed`)}  ${c('33', `${score.counts.warn} warnings`)}  ${c('31', `${score.counts.fail} failed`)}  ${dim(`${score.counts.info} info · ${score.counts.skip} skipped`)}`);

  const top = [...fails.sort(bySeverity), ...warns.sort(bySeverity)].slice(0, 5);
  if (top.length) {
    out.push('');
    out.push(bold('  Fix first'));
    top.forEach((r, i) => {
      out.push(`  ${i + 1}. ${r.title} ${dim(`(${r.id})`)}`);
      out.push(`     ${r.fix}`);
      out.push(dim(`     ${r.ref}`));
    });
  }
  for (const n of notes) {
    out.push('');
    out.push(`  ${c('36', 'Note')}  ${n}`);
  }
  out.push('');
  out.push(dim('  Results describe the tests run at the time shown; they are not a guarantee that no vulnerabilities exist.'));
  out.push('');
  return out.join('\n');
}

const SEV_RANK = { high: 0, medium: 1, low: 2, info: 3 };
function bySeverity(a, b) {
  return SEV_RANK[a.severity] - SEV_RANK[b.severity];
}
