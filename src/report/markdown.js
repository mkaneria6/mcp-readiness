import { CATEGORY_ORDER } from '../checks/registry.js';

const ICON = { pass: '✅ Pass', fail: '❌ Fail', warn: '⚠️ Warning', info: 'ℹ️ Info', skip: '— Skipped' };
const esc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
// Inline code that survives backticks inside the text.
const code = (s) => {
  const t = String(s ?? '').replace(/\r?\n/g, ' ');
  return t.includes('`') ? `\`\` ${t} \`\`` : `\`${t}\``;
};

export function renderMarkdown(report) {
  const { meta, results, score, notes } = report;
  const lines = [];
  lines.push(meta.kind === 'local' ? '# MCP security check: AI tools on this computer' : '# MCP server readiness report');
  lines.push('');
  lines.push(`**Grade: ${score.grade}${score.value !== null ? ` (${score.value}/100)` : ''}** · ${score.counts.pass} passed · ${score.counts.warn} warnings · ${score.counts.fail} failed${score.capped ? ' · capped at C by a high-severity failure' : ''}`);
  lines.push('');
  lines.push('| | |');
  lines.push('| --- | --- |');
  if (meta.target) lines.push(`| Target | \`${esc(meta.target)}\` |`);
  if (meta.repo) lines.push(`| Repository | \`${esc(meta.repo)}\` |`);
  if (meta.serverInfo?.name) lines.push(`| Server | ${esc(meta.serverInfo.name)} ${esc(meta.serverInfo.version || '')} |`);
  if (meta.protocolVersion) lines.push(`| Protocol | ${meta.protocolVersion} (${meta.mode === 'modern' ? 'stateless' : 'legacy handshake'}) |`);
  if (meta.toolCount !== null) lines.push(`| Tools | ${meta.toolCount} |`);
  lines.push(`| Tests | ${meta.active ? 'passive + active' : 'passive only'} |`);
  lines.push(`| Scanned | ${meta.finishedAt} with ${meta.tool} |`);
  lines.push('');

  const issues = results.filter((r) => r.status === 'fail' || r.status === 'warn');
  if (issues.length) {
    lines.push('## What to fix');
    lines.push('');
    for (const r of issues.sort((a, b) => (a.status === b.status ? 0 : a.status === 'fail' ? -1 : 1))) {
      lines.push(`### ${r.status === 'fail' ? '❌' : '⚠️'} ${r.title} (${r.id}, ${r.severity})`);
      lines.push('');
      lines.push(r.message);
      if (r.details.length) {
        lines.push('');
        for (const d of r.details.slice(0, 20)) lines.push(`- ${code(d)}`);
        if (r.details.length > 20) lines.push(`- …and ${r.details.length - 20} more`);
      }
      lines.push('');
      lines.push(`**Fix:** ${r.fix}  `);
      lines.push(`**Reference:** ${r.ref}`);
      lines.push('');
    }
  }

  lines.push('## All checks');
  lines.push('');
  lines.push('| Check | Severity | Result | Detail |');
  lines.push('| --- | --- | --- | --- |');
  for (const cat of CATEGORY_ORDER) {
    for (const r of results.filter((x) => x.category === cat)) {
      lines.push(`| ${r.id} ${esc(r.title)} | ${r.severity} | ${ICON[r.status]} | ${esc(r.message)} |`);
    }
  }
  if (notes.length) {
    lines.push('');
    lines.push('## Notes');
    lines.push('');
    for (const n of notes) lines.push(`- ${n}`);
  }
  lines.push('');
  lines.push('_Results describe the tests run at the time shown. They are not a guarantee that no vulnerabilities exist._');
  lines.push('');
  return lines.join('\n');
}
