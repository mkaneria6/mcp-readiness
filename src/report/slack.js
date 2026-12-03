// A paste-ready Slack message (mrkdwn). Secrets are already masked upstream.

import { byPriority } from '../score.js';
import { describeSignature } from '../sign.js';

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const tidy = (s) => String(s ?? '').replace(/\b(\d+)((?: [a-z-]+){1,6})\((e?s)\)/gi, (_, n, w, suf) => `${n}${w}${n === '1' ? '' : suf}`);

export function renderSlack(report) {
  const { meta, results, score } = report;
  const lines = [];
  const where = meta.kind === 'local' ? 'AI tools on this computer' : meta.target;
  lines.push(`*MCP security check: ${where}* · Grade *${score.grade}*${score.value !== null ? ` (${score.value}/100)` : ''}`);
  if (meta.kind === 'local') {
    const clients = [...new Set((meta.inventory || []).filter((f) => f.servers.length).map((f) => f.client))];
    const bits = [`${plural(meta.serverCount, 'MCP server')} in ${plural(meta.fileCount, 'config file')}${clients.length ? ` (${clients.join(', ')})` : ''}`];
    if (meta.skills?.length) bits.push(plural(meta.skills.length, 'skill'));
    if (meta.ruleFiles?.length) bits.push(plural(meta.ruleFiles.length, 'rule file'));
    if (meta.listeners) bits.push(plural(meta.listeners.length, 'local listener'));
    lines.push(`Scanned ${bits.join(' · ')}`);
  } else if (meta.toolCount != null) {
    const bits = [plural(meta.toolCount, 'tool')];
    if (meta.promptCount !== undefined) bits.push(plural(meta.promptCount, 'prompt'), plural(meta.resourceCount, 'resource'));
    lines.push(`Inspected ${bits.join(' · ')}`);
  }
  lines.push(`:red_circle: ${score.counts.fail} failed   :large_yellow_circle: ${score.counts.warn} warnings   :white_check_mark: ${score.counts.pass} passed${score.counts.accepted ? `   :large_purple_circle: ${score.counts.accepted} accepted` : ''}`);
  if (report.gate) lines.push(`Policy *${report.gate.policy}*: ${report.gate.decision === 'PASS' ? ':white_check_mark: *PASS*' : `:no_entry: *FAIL* (${report.gate.reasons.length} reason${report.gate.reasons.length === 1 ? '' : 's'})`}`);
  if (report.diff) lines.push(`Since ${report.diff.baselineReportId || 'the baseline'}: grade ${report.diff.gradeFrom} → ${report.diff.gradeTo}, ${report.diff.newFindings.length} new, ${report.diff.resolved.length} resolved`);

  const issues = results.filter((r) => r.status === 'fail' || r.status === 'warn')
    .sort((a, b) => (a.status === b.status ? byPriority(a, b) : a.status === 'fail' ? -1 : 1));
  if (issues.length) {
    lines.push('');
    lines.push('*Fix first*');
    for (const r of issues.slice(0, 8)) {
      lines.push(`• ${r.status === 'fail' ? ':red_circle:' : ':large_yellow_circle:'} *${r.title}* (${r.id}): ${tidy(r.message)}`);
      for (const d of r.details.slice(0, 2)) lines.push(`    \`${d.replace(/`/g, "'")}\``);
      if (r.details.length > 2) lines.push(`    _…and ${r.details.length - 2} more_`);
    }
    if (issues.length > 8) lines.push(`_…and ${issues.length - 8} more findings in the full report_`);
  } else {
    lines.push('');
    lines.push('Nothing to fix. :tada:');
  }
  lines.push('');
  lines.push(`_${meta.tool}${meta.reportId ? ` · ${meta.reportId}` : ''}${report.signature ? ` · ${describeSignature(report.signature)}` : ''}${meta.kind === 'local' && !meta.connected ? ' · scanned locally, nothing left this computer' : ''}_`);
  return lines.join('\n');
}
