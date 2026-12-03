// A self-contained HTML evidence report for security reviewers. One file,
// no external assets, prints cleanly to PDF.

import { CATEGORY_ORDER, CHECKS } from '../checks/registry.js';
import { OWASP_MCP, OWASP_GAPS, NSA_CSI, NIST, MAPPING } from '../checks/frameworks.js';
import { TYPES, TYPE_ORDER } from '../checks/types.js';
import { byPriority } from '../score.js';
import { describeSignature } from '../sign.js';

const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const STATUS_LABEL = { pass: 'Pass', fail: 'Fail', warn: 'Warning', info: 'Info', skip: 'Not run', accepted: 'Risk accepted' };
const date = (iso) => (iso ? new Date(iso).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : '');

function link(href, text) {
  return `<a href="${esc(href)}">${esc(text)}</a>`;
}

function badge(status) {
  return `<span class="badge s-${esc(status)}">${esc(STATUS_LABEL[status] || status)}</span>`;
}

function frameworksCell(r) {
  const parts = [];
  if (r.frameworks.owasp.length) parts.push(`<div><b>OWASP MCP:</b> ${r.frameworks.owasp.map((o) => `${esc(o)} ${esc(OWASP_MCP.items[o])}`).join('; ')}</div>`);
  if (r.frameworks.nsa.length) parts.push(`<div><b>NSA CSI:</b> ${r.frameworks.nsa.map((n) => `“${esc(n)}”`).join('; ')}</div>`);
  if (r.frameworks.nist.length) parts.push(`<div><b>NIST 800-53:</b> ${r.frameworks.nist.map((c) => `${esc(c)} ${esc(NIST.controls[c])}`).join('; ')}</div>`);
  return parts.join('');
}

function typeChip(type) {
  return `<span class="type t-${esc(type)}">${esc(TYPES[type]?.label || type)}</span>`;
}

function finding(r) {
  const reproduce = r.reproduce?.length ? `<h4>Reproduce</h4><pre class="repro">${esc(r.reproduce.join('\n'))}</pre>` : '';
  const details = r.details.length ? `<h4>Details</h4><ul class="mono">${r.details.slice(0, 25).map((d) => `<li>${esc(d)}</li>`).join('')}${r.details.length > 25 ? `<li>…and ${r.details.length - 25} more</li>` : ''}</ul>` : '';
  const evidence = r.evidence?.length ? `<h4>Observed evidence</h4><ul class="mono">${r.evidence.map((e) => `<li>${esc(e)}</li>`).join('')}</ul>` : '';
  const acceptance = r.acceptance
    ? `<div class="note accepted"><b>Risk accepted</b> by ${esc(r.acceptance.approvedBy || r.acceptance.owner)} (owner ${esc(r.acceptance.owner)}) until ${esc(r.acceptance.expires)}. Reason: ${esc(r.acceptance.reason)}</div>`
    : r.acceptanceExpired ? `<div class="note expired"><b>Risk acceptance expired</b> on ${esc(r.acceptanceExpired.expires)} (owner ${esc(r.acceptanceExpired.owner)}). It no longer applies.</div>` : '';
  return `<section class="finding sev-${esc(r.severity)}" id="${esc(r.id)}">
  <div class="fhead">${badge(r.status)} <span class="sev">${esc(r.severity.toUpperCase())}</span> ${typeChip(r.type)} <h3>${esc(r.title)}</h3> <span class="id">${esc(r.id)}</span></div>
  <p class="msg">${esc(r.message)}</p>
  ${acceptance}
  ${details}
  ${evidence}
  ${reproduce}
  <h4>Remediation</h4><p>${esc(r.fix)}</p>
  <table class="kv">
    <tr><th>Confidence</th><td>${esc(r.confidence)}${r.confidence !== 'high' ? ' — confirm manually before acting' : ''}</td></tr>
    ${r.limits ? `<tr><th>What this check cannot tell you</th><td>${esc(r.limits)}</td></tr>` : ''}
    <tr><th>Primary reference</th><td>${link(r.ref, r.ref)}</td></tr>
    <tr><th>Related requirements</th><td>${frameworksCell(r) || 'None mapped'}</td></tr>
  </table>
</section>`;
}

const AUTH_TESTS = ['MCP-A01', 'MCP-A02', 'MCP-A03', 'MCP-A04', 'MCP-A05', 'MCP-A06', 'MCP-A07', 'MCP-A08', 'MCP-A09', 'MCP-A10', 'MCP-A11', 'MCP-A12', 'MCP-X01', 'MCP-X02', 'MCP-X03'];

function authSection(results) {
  const rows = AUTH_TESTS.map((id) => results.find((r) => r.id === id)).filter(Boolean);
  if (!rows.length) return '';
  const ran = rows.filter((r) => r.status !== 'skip');
  const failed = ran.filter((r) => r.status === 'fail').length;
  // Checks skipped for the same reason share one row.
  const out = [];
  for (const r of rows) {
    const prev = out[out.length - 1];
    if (r.status === 'skip' && prev?.skip && prev.message === r.message) { prev.ids.push(r.id); continue; }
    out.push(r.status === 'skip' ? { skip: true, message: r.message, ids: [r.id], title: r.title } : r);
  }
  const body = out.map((r) => (r.skip
    ? `<tr><td class="mono">${esc(r.ids.length > 2 ? `${r.ids[0]} … ${r.ids[r.ids.length - 1]}` : r.ids.join(', '))}</td><td>${r.ids.length === 1 ? esc(r.title) : `${r.ids.length} checks`}</td><td>${badge('skip')}</td><td>${esc(r.message)}</td></tr>`
    : `<tr><td class="mono nowrap"><a href="#${esc(r.id)}">${esc(r.id)}</a></td><td>${esc(r.title)}</td><td>${badge(r.status)}</td><td>${esc(r.message)}${r.evidence?.length ? `<div class="mono sub">${esc(r.evidence[0])}</div>` : ''}</td></tr>`)).join('');
  return `<h2>Authentication and authorization tests</h2>
<p>${ran.length} of ${rows.length} tests ran${ran.length ? `; ${failed} failed` : ''}. Tests that did not run are listed with the reason, and under “Not tested” below.</p>
<table class="grid"><thead><tr><th>ID</th><th>Test</th><th>Result</th><th>Observed</th></tr></thead><tbody>${body}</tbody></table>`;
}

function untestedSection(results, profile) {
  const groups = new Map();
  for (const r of results.filter((x) => x.status === 'skip')) {
    const key = r.message;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r.id);
  }
  const na = [...groups].filter(([msg]) => msg.startsWith('Not applicable'));
  const skipped = [...groups].filter(([msg]) => !msg.startsWith('Not applicable'));
  const gaps = Object.entries(OWASP_GAPS).map(([code, why]) => `<li><b>OWASP ${esc(code)} ${esc(OWASP_MCP.items[code])}</b>: ${esc(why)}</li>`);
  const li = ([msg, ids]) => `<li><b class="mono">${esc(ids.join(', '))}</b>: ${esc(msg)}</li>`;
  return `<h2>Not tested</h2>
<ul>
  ${skipped.map(li).join('')}
  ${gaps.join('')}
  <li><b>Behaviour inside tools</b>: business logic, per-record authorization, injection and SSRF in tool arguments, and data handling need code review or manual testing.</li>
</ul>
${na.length ? `<h3>Not applicable to the ${esc(profile?.title?.toLowerCase() || 'chosen')} profile</h3><ul>${na.map(li).join('')}</ul>` : ''}`;
}

function owaspCoverage(results) {
  const rows = Object.entries(OWASP_MCP.items).map(([code, name]) => {
    const related = results.filter((r) => r.frameworks.owasp.includes(code));
    const ran = related.filter((r) => r.status !== 'skip');
    let summary;
    if (!CHECKS.some((c) => MAPPING[c.id]?.owasp.includes(code))) summary = `<span class="gap">Not assessed by automated checks.</span> ${esc(OWASP_GAPS[code] || '')}`;
    else if (!related.length) {
      const other = CHECKS.filter((c) => MAPPING[c.id]?.owasp.includes(code)).map((c) => c.id);
      const where = other.some((id) => /^MCP-[CNK]/.test(id)) ? 'mcpready local' : 'mcpready scan';
      summary = `<span class="gap">Not part of this scan type.</span> Covered by ${esc(other.join(', '))} in <code>${where}</code>.`;
    } else if (!ran.length) summary = '<span class="gap">Relevant checks did not run in this scan.</span>';
    else {
      const n = (k, word) => `${k} ${word}${k === 1 ? '' : 's'}`;
      const f = ran.filter((r) => r.status === 'fail').length;
      const w = ran.filter((r) => r.status === 'warn').length;
      const a = ran.filter((r) => r.status === 'accepted').length;
      summary = `${n(ran.length, 'check')} ran: ${f} failed, ${n(w, 'warning')}${a ? `, ${a} accepted` : ''}.`;
    }
    return `<tr><td><b>${esc(code)}</b> ${esc(name)}</td><td>${related.map((r) => `<a href="#${esc(r.id)}">${esc(r.id)}</a> ${badge(r.status)}`).join(' ') || '—'}</td><td>${summary}</td></tr>`;
  });
  return `<table class="grid"><thead><tr><th>OWASP MCP Top 10 ${esc(OWASP_MCP.version)}</th><th>Checks</th><th>Coverage in this scan</th></tr></thead><tbody>${rows.join('')}</tbody></table>`;
}

export function renderHtml(report, { preparedFor, assessor } = {}) {
  const { meta, results, score, gate, diff, notes } = report;
  const statusRank = { fail: 0, warn: 1, accepted: 2 };
  const issues = results.filter((r) => r.status === 'fail' || r.status === 'warn' || r.status === 'accepted')
    .sort((a, b) => statusRank[a.status] - statusRank[b.status] || byPriority(a, b));
  const findingsHtml = issues.length
    ? TYPE_ORDER.map((t) => {
      const list = issues.filter((r) => r.type === t);
      if (!list.length) return '';
      const openN = list.filter((r) => r.status !== 'accepted').length;
      const acc = list.length - openN;
      return `<h3 class="tgroup">${typeChip(t)} ${openN} open ${esc(openN === 1 ? TYPES[t].label.toLowerCase().replace(/^hardening$/, 'hardening recommendation') : TYPES[t].plural)}${acc ? `, ${acc} accepted` : ''}</h3><p class="sub">${esc(TYPES[t].description)}</p>${list.map(finding).join('\n')}`;
    }).join('\n')
    : '<p>No failures or warnings.</p>';
  const open = (t) => (score.open ? score.open[t].fail + score.open[t].warn : 0);
  const tiles = score.open
    ? `<div class="tiles">${TYPE_ORDER.map((t) => `<div class="tile ${t === 'vulnerability' && open(t) ? 'bad' : ''}"><div class="n">${open(t)}</div><div>${esc(open(t) === 1 ? TYPES[t].label : TYPES[t].plural.replace(/^./, (ch) => ch.toUpperCase()))}</div>${t === 'vulnerability' && score.open[t].high ? `<div class="sub">${score.open[t].high} high severity</div>` : ''}</div>`).join('')}</div>`
    : '';
  const local = meta.kind === 'local';
  const title = local ? 'MCP security check: AI tools on a workstation' : 'MCP server security readiness report';
  const target = local ? `AI tools on this computer (${meta.serverCount} MCP servers in ${meta.fileCount} config files)` : meta.target;
  const limits = [...new Set(results.filter((r) => r.status !== 'skip' && r.limits).map((r) => `${r.id}: ${r.limits}`))];

  const decision = gate
    ? `<div class="decision ${gate.decision === 'PASS' ? 'ok' : 'bad'}"><div class="big">Policy decision: ${esc(gate.decision)}</div><div>Policy: ${esc(gate.policy)}</div>${gate.reasons.length ? `<ul>${gate.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>` : '<p>No blocking findings under this policy.</p>'}</div>`
    : '<div class="decision neutral"><div class="big">No approval policy applied</div><div>Run with <code>--policy</code> to record an approve/block decision.</div></div>';

  const scope = local
    ? `<table class="kv"><tr><th>Scope</th><td>${esc(target)}</td></tr>${meta.project ? `<tr><th>Project folder</th><td>${esc(meta.project)}</td></tr>` : ''}<tr><th>Network</th><td>${meta.connected ? 'Configured servers were contacted (--connect)' : 'Nothing left the computer; only local ports were probed'}</td></tr></table>
       <h3>Inventory</h3><table class="grid"><thead><tr><th>AI tool</th><th>Config file</th><th>Servers</th></tr></thead><tbody>${(meta.inventory || []).map((f) => `<tr><td>${esc(f.client)}${f.scope !== 'user' ? ` (${esc(f.scope)})` : ''}</td><td class="mono">${esc(f.file)}</td><td>${f.error ? `Could not parse: ${esc(f.error)}` : f.servers.map((s) => `<div class="mono">${esc(s.name)} — ${esc(s.transport)}: ${esc(s.target)}</div>`).join('') || 'none'}</td></tr>`).join('')}</tbody></table>`
    : `<table class="kv"><tr><th>Target</th><td class="mono">${esc(meta.target)}</td></tr>${meta.serverInfo?.name ? `<tr><th>Server</th><td>${esc(meta.serverInfo.name)} ${esc(meta.serverInfo.version || '')}</td></tr>` : ''}${meta.protocolVersion ? `<tr><th>Protocol</th><td>${esc(meta.protocolVersion)} (${meta.mode === 'modern' ? 'stateless' : 'legacy initialize handshake'})</td></tr>` : ''}${meta.toolCount !== null && meta.toolCount !== undefined ? `<tr><th>Tools inspected</th><td>${esc(meta.toolCount)}</td></tr>` : ''}${meta.profile ? `<tr><th>Deployment profile</th><td><b>${esc(meta.profile.title)}</b>: ${esc(meta.profile.description)}</td></tr>` : ''}${meta.contactedHosts ? `<tr><th>Network</th><td>${meta.contactedHosts.length ? `Requests were sent only to ${meta.contactedHosts.map((h) => `<span class="mono">${esc(h)}</span>`).join(', ')}. No data was sent to any analysis service.` : 'No network requests (stdio server).'}</td></tr>` : ''}<tr><th>Test types</th><td>${meta.active ? 'Passive discovery plus active tests (invalid token, untrusted Origin, malformed input), run with the owner\'s permission' : 'Passive only: the requests any MCP client makes when it connects'}</td></tr>${meta.repo ? `<tr><th>Source repository</th><td class="mono">${esc(meta.repo)}</td></tr>` : ''}</table>`;

  const diffHtml = diff
    ? `<h2>Changes since the previous report</h2><p>Compared with ${esc(diff.baselineReportId || diff.baselineFile)} from ${esc(date(diff.baselineDate))}${diff.sameTarget ? '' : ' (<b>different target</b>)'}: grade ${esc(diff.gradeFrom)} → ${esc(diff.gradeTo)}, ${diff.newFindings.length} new, ${diff.resolved.length} resolved, ${diff.unchanged} unchanged.</p>
       ${diff.newFindings.length ? `<h3>New</h3><ul class="mono">${diff.newFindings.map((f) => `<li>${esc(f.id)} (${esc(f.severity)}) ${esc(f.detail)}</li>`).join('')}</ul>` : ''}
       ${diff.resolved.length ? `<h3>Resolved</h3><ul class="mono">${diff.resolved.map((f) => `<li>${esc(f.id)} ${esc(f.detail)}</li>`).join('')}</ul>` : ''}`
    : '';

  const acceptedHtml = gate && (gate.accepted.length || gate.expired.length)
    ? `<h2>Risk acceptance register</h2><table class="grid"><thead><tr><th>Check</th><th>Reason</th><th>Owner / approver</th><th>Expires</th><th>State</th></tr></thead><tbody>${[...gate.accepted.map((a) => ({ ...a, state: 'Active' })), ...gate.expired.map((a) => ({ ...a, state: 'Expired' }))].map((a) => `<tr><td>${esc(a.check)} ${esc(a.title)}</td><td>${esc(a.reason)}</td><td>${esc(a.owner)}${a.approvedBy ? `<br>${esc(a.approvedBy)}` : ''}</td><td class="nowrap">${esc(a.expires)}</td><td>${esc(a.state)}</td></tr>`).join('')}</tbody></table>`
    : '';

  const all = CATEGORY_ORDER.flatMap((cat) => results.filter((r) => r.category === cat))
    .map((r) => `<tr><td class="mono nowrap">${esc(r.id)}</td><td>${esc(r.title)}</td><td>${esc(TYPES[r.type]?.label || r.type)}</td><td>${esc(r.severity)}</td><td>${badge(r.status)}</td><td>${esc(r.message)}</td></tr>`).join('');

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} — ${esc(meta.reportId || '')}</title>
<style>
:root{--ink:#17202a;--muted:#5d6b78;--line:#d8dee4;--bg:#fff;--soft:#f5f7f9;--fail:#b42318;--warn:#a15c07;--pass:#1a7f37;--acc:#6941c6;--info:#175cd3}
*{box-sizing:border-box}body{font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg);margin:0}
main{max-width:960px;margin:0 auto;padding:40px 28px}h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}h3{font-size:15px;margin:0}h4{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:14px 0 4px}
.sub{color:var(--muted)}.nowrap{white-space:nowrap}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;word-break:break-word}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px 24px;margin:18px 0;color:var(--muted);font-size:13px}.meta b{color:var(--ink);display:block}
.summary{display:grid;grid-template-columns:200px 1fr;gap:16px;align-items:stretch}.grade{border:1px solid var(--line);border-radius:10px;padding:16px;text-align:center}.grade .g{font-size:54px;font-weight:700;line-height:1}.counts{color:var(--muted);font-size:13px;margin-top:6px}
.decision{border-radius:10px;padding:16px;border:1px solid var(--line)}.decision .big{font-size:18px;font-weight:700}.decision.ok{border-color:var(--pass);background:#eefbf1}.decision.bad{border-color:var(--fail);background:#fef3f2}.decision.neutral{background:var(--soft)}.decision ul{margin:8px 0 0 18px;padding:0}
.badge{display:inline-block;font-size:11px;font-weight:600;padding:1px 7px;border-radius:10px;border:1px solid currentColor;white-space:nowrap}.s-fail{color:var(--fail)}.s-warn{color:var(--warn)}.s-pass{color:var(--pass)}.s-accepted{color:var(--acc)}.s-info{color:var(--info)}.s-skip{color:var(--muted)}
.finding{border:1px solid var(--line);border-left:4px solid var(--line);border-radius:8px;padding:14px 16px;margin:12px 0;page-break-inside:avoid}.finding.sev-high{border-left-color:var(--fail)}.finding.sev-medium{border-left-color:var(--warn)}.finding.sev-low{border-left-color:var(--info)}
.fhead{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.fhead .id{margin-left:auto;color:var(--muted);font-family:ui-monospace,Menlo,monospace;font-size:12px}.sev{font-size:11px;font-weight:700;color:var(--muted)}.msg{margin:8px 0 0}
ul{margin:4px 0 0 18px;padding:0}li{margin:2px 0}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{text-align:left;vertical-align:top;padding:6px 8px;border-top:1px solid var(--line)}.kv th{width:230px;color:var(--muted);font-weight:500}.grid thead th{background:var(--soft);font-size:12px;color:var(--muted)}
.note{border-radius:6px;padding:8px 10px;margin:8px 0;font-size:13px}.note.accepted{background:#f4f3ff;border:1px solid #d9d6fe}.note.expired{background:#fffaeb;border:1px solid #fedf89}.gap{color:var(--warn);font-weight:600}
.type{font-size:11px;font-weight:600;padding:1px 7px;border-radius:4px;white-space:nowrap}.t-vulnerability{background:#fef3f2;color:var(--fail)}.t-conformance{background:#fffaeb;color:var(--warn)}.t-hardening{background:var(--soft);color:var(--muted)}
.tgroup{margin:22px 0 2px;font-size:16px}.verdict{font-size:16px;font-weight:600;margin:16px 0 8px}
.tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}.tile{border:1px solid var(--line);border-radius:10px;padding:10px 14px}.tile .n{font-size:26px;font-weight:700}.tile.bad{border-color:var(--fail);background:#fef3f2}
pre.repro{background:var(--soft);border:1px solid var(--line);border-radius:6px;padding:10px;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all;margin:4px 0}
footer{margin-top:40px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:12px}a{color:var(--info)}
@media print{main{padding:0}a{color:inherit;text-decoration:none}h2{page-break-after:avoid}}
</style></head><body><main>
<h1>${esc(title)}</h1>
<div class="sub">${esc(target)}</div>
<div class="meta">
  ${preparedFor ? `<div><b>Prepared for</b>${esc(preparedFor)}</div>` : ''}
  ${assessor ? `<div><b>Assessed by</b>${esc(assessor)}</div>` : ''}
  <div><b>Date</b>${esc(date(meta.finishedAt))}</div>
  <div><b>Scanner</b>${esc(meta.tool)}</div>
  <div><b>Report ID</b><span class="mono">${esc(meta.reportId || '—')}</span></div>
</div>

<h2>Summary</h2>
<div class="summary">
  <div class="grade"><div class="g">${esc(score.grade)}</div><div>${score.value !== null ? `${esc(score.value)}/100` : ''}</div><div class="counts">${score.counts.fail} failed · ${score.counts.warn} warnings · ${score.counts.pass} passed${score.counts.accepted ? ` · ${score.counts.accepted} accepted` : ''}</div>${score.capped ? `<div class="counts">Capped at ${esc(score.cappedBy)} by ${score.cappedBy === 'C' ? 'a high-severity vulnerability' : 'an open vulnerability'}</div>` : ''}</div>
  ${decision}
</div>
${score.verdict ? `<p class="verdict">${esc(score.verdict)}.</p>` : ''}
${tiles}

<h2>Scope and method</h2>
${scope}

${diffHtml}

${local ? '' : authSection(results)}

<h2>Findings</h2>
${findingsHtml}

${acceptedHtml}

<h2>Framework coverage</h2>
<p class="sub">Mappings show which requirements each check gathers evidence for. Passing a check does not by itself satisfy a requirement. Sources: ${link(OWASP_MCP.url, `OWASP MCP Top 10 ${OWASP_MCP.version}`)}; ${link(NSA_CSI.url, `NSA CSI “${NSA_CSI.title}”, ${NSA_CSI.id}`)}; ${link(NIST.url, `NIST ${NIST.version}`)}.</p>
${owaspCoverage(results)}

${untestedSection(results, meta.profile)}

<h2>Limitations</h2>
<ul>
  <li>This report records the automated tests listed below, run at the time shown. It is not a certification and does not prove the absence of vulnerabilities.</li>
  ${limits.map((l) => `<li>${esc(l)}</li>`).join('')}
  ${(notes || []).map((n) => `<li>${esc(n)}</li>`).join('')}
</ul>

<h2>All checks</h2>
<table class="grid"><thead><tr><th>ID</th><th>Check</th><th>Type</th><th>Severity</th><th>Result</th><th>Detail</th></tr></thead><tbody>${all}</tbody></table>

<footer>Generated by ${esc(meta.tool)} on ${esc(date(meta.finishedAt))}. Report ID ${esc(meta.reportId || '—')}; SHA-256 of the report content: <span class="mono">${esc(meta.contentSha256 || '—')}</span>. Check that the matching JSON report is unaltered with <code>mcpready verify report.json</code>.${report.signature ? ` ${esc(describeSignature(report.signature))}; check who signed it with <code>mcpready verify report.json --public-key &lt;their key&gt;.pub</code>.` : ''}</footer>
</main></body></html>
`;
}
