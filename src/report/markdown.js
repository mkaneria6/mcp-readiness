import { CATEGORY_ORDER } from '../checks/registry.js';
import { OWASP_MCP, NIST } from '../checks/frameworks.js';
import { TYPES } from '../checks/types.js';
import { openSummary, byPriority } from '../score.js';
import { describeSignature } from '../sign.js';

const ICON = { pass: '✅ Pass', fail: '❌ Fail', warn: '⚠️ Warning', info: 'ℹ️ Info', skip: '— Skipped', accepted: '◆ Risk accepted' };
const esc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const tidy = (s) => String(s ?? '').replace(/\b(\d+)((?: [a-z-]+){1,6})\((e?s)\)/gi, (_, n, w, suf) => `${n}${w}${n === '1' ? '' : suf}`);
// Inline code that survives backticks inside the text.
const code = (s) => {
  const t = String(s ?? '').replace(/\r?\n/g, ' ');
  return t.includes('`') ? `\`\` ${t} \`\`` : `\`${t}\``;
};

export function renderMarkdown(report) {
  const { meta, results, score, notes } = report;
  const local = meta.kind === 'local';
  const lines = [];
  lines.push(local ? '# MCP security check: AI tools on this computer' : '# MCP server readiness report');
  lines.push('');
  lines.push(`**Grade: ${score.grade}${score.value !== null ? ` (${score.value}/100)` : ''}** · ${score.counts.pass} passed · ${score.counts.warn} warnings · ${score.counts.fail} failed${score.counts.accepted ? ` · ${score.counts.accepted} accepted` : ''}${score.capped ? ` · capped at ${score.cappedBy} by ${score.cappedBy === 'C' ? 'a high-severity vulnerability' : 'an open vulnerability'}` : ''}`);
  lines.push('');
  if (score.open) {
    lines.push(`**${score.verdict}.** Open findings: ${openSummary(score)}.`);
    lines.push('');
  }
  lines.push('| | |');
  lines.push('| --- | --- |');
  if (local) {
    const scopeBits = [`${plural(meta.serverCount, 'MCP server')} in ${plural(meta.fileCount, 'config file')} across ${plural(meta.clientCount, 'AI tool')}`];
    if (meta.skills?.length) scopeBits.push(plural(meta.skills.length, 'agent skill'));
    if (meta.ruleFiles?.length) scopeBits.push(plural(meta.ruleFiles.length, 'AI rule file'));
    lines.push(`| Scope | ${esc(scopeBits.join(' · '))} |`);
    if (meta.machine) lines.push(`| Machine | \`${esc(meta.machine)}\` |`);
    if (meta.project) lines.push(`| Project | \`${esc(meta.project)}\` |`);
    lines.push(`| Network | ${meta.connected ? 'Configured servers contacted (`--connect`)' : 'Nothing left this computer'} |`);
  } else {
    if (meta.target) lines.push(`| Target | \`${esc(meta.target)}\` |`);
    if (meta.repo) lines.push(`| Repository | \`${esc(meta.repo)}\` |`);
    if (meta.serverInfo?.name) lines.push(`| Server | ${esc(meta.serverInfo.name)} ${esc(meta.serverInfo.version || '')} |`);
    if (meta.protocolVersion) lines.push(`| Protocol | ${meta.protocolVersion} (${meta.mode === 'modern' ? 'stateless' : 'legacy handshake'}) |`);
    if (meta.toolCount != null) {
      const surface = meta.promptCount !== undefined
        ? `${plural(meta.toolCount, 'tool')}, ${plural(meta.promptCount, 'prompt')}, ${plural(meta.resourceCount, 'resource')}, ${plural(meta.resourceTemplateCount, 'resource template')}`
        : String(meta.toolCount);
      lines.push(`| ${meta.promptCount !== undefined ? 'Inspected' : 'Tools'} | ${surface} |`);
    }
    lines.push(`| Tests | ${meta.active ? 'passive + active' : 'passive only'} |`);
    if (meta.profile) lines.push(`| Profile | ${meta.profile.title}: ${esc(meta.profile.description)} |`);
    if (meta.contactedHosts) lines.push(`| Network | ${meta.contactedHosts.length ? `Contacted only ${meta.contactedHosts.map((h) => `\`${h}\``).join(', ')}` : 'No network requests'} |`);
  }
  lines.push(`| Scanned | ${meta.finishedAt} with ${meta.tool} |`);
  if (meta.reportId) lines.push(`| Report ID | \`${meta.reportId}\` |`);
  if (report.signature) lines.push(`| Signature | ${esc(describeSignature(report.signature))} |`);
  lines.push('');
  if (local && meta.inventory?.length) {
    lines.push('## Inventory');
    lines.push('');
    lines.push('| AI tool | Config file | Servers |');
    lines.push('| --- | --- | --- |');
    for (const f of meta.inventory) {
      const srvs = f.error ? `Could not parse: ${esc(f.error)}` : f.servers.length ? f.servers.map((s) => `${code(s.name)} (${s.transport})`).join(', ') : 'none';
      lines.push(`| ${esc(f.client)}${f.scope !== 'user' ? ` (${esc(f.scope)})` : ''} | ${code(f.file)} | ${srvs} |`);
    }
    lines.push('');
  }
  if (report.gate) {
    const g = report.gate;
    lines.push(`## Policy decision: ${g.decision === 'PASS' ? '✅ PASS' : '❌ FAIL'}`);
    lines.push('');
    lines.push(`Policy: ${g.policy}`);
    if (g.reasons.length) { lines.push(''); for (const r of g.reasons) lines.push(`- ${r}`); }
    if (g.accepted.length || g.expired.length) {
      lines.push('');
      lines.push('| Accepted risk | Reason | Owner | Expires | State |');
      lines.push('| --- | --- | --- | --- | --- |');
      for (const a of g.accepted) lines.push(`| ${a.check} ${esc(a.title)} | ${esc(a.reason)} | ${esc(a.approvedBy || a.owner)} | ${a.expires} | Active |`);
      for (const a of g.expired) lines.push(`| ${a.check} ${esc(a.title)} | ${esc(a.reason)} | ${esc(a.approvedBy || a.owner)} | ${a.expires} | Expired |`);
    }
    lines.push('');
  }
  if (report.diff) {
    const d = report.diff;
    lines.push('## Changes since the baseline');
    lines.push('');
    lines.push(`Compared with ${d.baselineReportId || d.baselineFile}${d.baselineDate ? ` (${d.baselineDate.slice(0, 10)})` : ''}: grade ${d.gradeFrom} → ${d.gradeTo}, **${d.newFindings.length} new**, ${d.resolved.length} resolved, ${d.unchanged} unchanged.`);
    for (const f of d.newFindings.slice(0, 20)) lines.push(`- ➕ ${f.id} (${f.severity}): ${code(f.detail)}`);
    for (const f of d.resolved.slice(0, 20)) lines.push(`- ➖ ${f.id}: ${code(f.detail)}`);
    lines.push('');
  }

  const issues = results.filter((r) => r.status === 'fail' || r.status === 'warn' || r.status === 'accepted');
  if (issues.length) {
    lines.push('## What to fix');
    lines.push('');
    const rank = { fail: 0, warn: 1, accepted: 2 };
    for (const r of issues.sort((a, b) => rank[a.status] - rank[b.status] || byPriority(a, b))) {
      lines.push(`### ${r.status === 'fail' ? '❌' : r.status === 'accepted' ? '◆' : '⚠️'} ${r.title} (${r.id}, ${r.severity} ${TYPES[r.type]?.label.toLowerCase() || r.type})`);
      lines.push('');
      lines.push(tidy(r.message));
      if (r.details.length) {
        lines.push('');
        for (const d of r.details.slice(0, 20)) lines.push(`- ${code(d)}`);
        if (r.details.length > 20) lines.push(`- …and ${r.details.length - 20} more`);
      }
      if (r.evidence?.length) {
        lines.push('');
        lines.push('**Observed:**');
        for (const e of r.evidence) lines.push(`- ${code(e)}`);
      }
      if (r.reproduce?.length) {
        lines.push('');
        lines.push('<details><summary>Reproduce</summary>');
        lines.push('');
        lines.push('```bash');
        lines.push(r.reproduce.join('\n'));
        lines.push('```');
        lines.push('');
        lines.push('</details>');
      }
      lines.push('');
      lines.push(`**Fix:** ${r.fix}  `);
      lines.push(`**Confidence:** ${r.confidence}${r.limits ? ` · **Limits:** ${r.limits}` : ''}  `);
      const fw = [
        ...r.frameworks.owasp.map((o) => `OWASP ${o} ${OWASP_MCP.items[o]}`),
        ...r.frameworks.nsa.map((n) => `NSA “${n}”`),
        ...r.frameworks.nist.map((c) => `NIST ${c} ${NIST.controls[c]}`),
      ];
      if (fw.length) lines.push(`**Related requirements:** ${fw.join('; ')}  `);
      lines.push(`**Reference:** ${r.ref}`);
      lines.push('');
    }
  }

  lines.push('## All checks');
  lines.push('');
  lines.push(`<details><summary>Show all ${results.length} checks</summary>`);
  lines.push('');
  lines.push('| Check | Severity | Result | Detail |');
  lines.push('| --- | --- | --- | --- |');
  for (const cat of CATEGORY_ORDER) {
    for (const r of results.filter((x) => x.category === cat)) {
      lines.push(`| ${r.id} ${esc(r.title)} | ${r.severity} | ${ICON[r.status]} | ${esc(tidy(r.message))} |`);
    }
  }
  lines.push('');
  lines.push('</details>');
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
