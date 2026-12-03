// Fleet (company-wide) report: one self-contained HTML file for the CISO or
// IT lead. Page 1 answers "how exposed are we and what do we do first";
// the rest is the inventory an IT team works through. Tables filter as you
// type; printing expands everything.

import { describeSignature } from '../sign.js';
import { CHECK_BY_ID } from '../checks/registry.js';
import { IMPACT } from '../assess/impact.js';

const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const pct = (n, total) => (total ? `${Math.round((n / total) * 100)}%` : '—');
const day = (iso) => (iso ? String(iso).slice(0, 10) : '—');
const names = (list, max = 6) => esc(list.slice(0, max).join(', ')) + (list.length > max ? ` <span class="sub">+${list.length - max} more</span>` : '');

function actions(f) {
  const s = f.summary;
  const out = [];
  for (const srv of f.servers.filter((x) => x.advisories.length)) {
    for (const a of srv.advisories) out.push({ tone: 'crit', text: `Remove or upgrade ${srv.package?.name || srv.key} on ${plural(a.machines.length, 'machine')} (${a.id}: ${a.summary}${a.fixed ? `; fixed in ${a.fixed}` : ''}).`, who: a.machines });
  }
  if (f.exposedMachines.length) out.push({ tone: 'crit', text: `Close MCP servers that anyone on the network can reach without login, on ${plural(f.exposedMachines.length, 'machine')}.`, who: f.exposedMachines });
  if (f.reusedSecrets.length) out.push({ tone: 'high', text: `Rotate ${plural(f.reusedSecrets.length, 'secret')} that ${f.reusedSecrets.length === 1 ? 'is' : 'are'} copied onto several machines, then issue one credential per person.`, who: [...new Set(f.reusedSecrets.flatMap((r) => r.machines))] });
  const fail = (id) => f.checks.find((c) => c.id === id && c.fail.length);
  for (const [id, text] of [['MCP-C01', 'Move plaintext API keys out of AI tool configs'], ['MCP-K03', 'Inspect AI rule files with hidden characters (possible backdoor)'], ['MCP-K04', 'Review AI rule files that tell the assistant to work against the user'], ['MCP-K01', 'Remove agent skills with hidden characters'], ['MCP-K02', 'Review agent skills with risky commands'], ['MCP-C03', 'Switch remote MCP servers from http:// to https://']]) {
    const c = fail(id);
    if (c) out.push({ tone: 'high', text: `${text} (${plural(c.fail.length, 'machine')}).`, who: c.fail });
  }
  if (s.shadowServers) out.push({ tone: 'med', text: `Decide on ${plural(s.shadowServers, 'unapproved MCP server')} found on ${plural(s.machinesWithShadow, 'machine')}: approve, replace or remove.`, who: [] });
  else if (s.shadowServers === null && s.distinctServers) out.push({ tone: 'med', text: `Agree an approved list of MCP servers (${plural(s.distinctServers, 'distinct server')} in use today), then re-run with --approved to see shadow MCP.`, who: [] });
  const unpinned = f.servers.filter((x) => x.unpinnedOn.length).length;
  if (unpinned) out.push({ tone: 'med', text: `Pin versions for ${plural(unpinned, 'package')} launched without one, so an upstream release cannot change what runs.`, who: [] });
  return out;
}

function tiles(f) {
  const s = f.summary;
  const t = [
    ['Machines scanned', s.machines, `${s.clean} with nothing flagged`],
    ['Machines with serious problems', s.machinesWithHighFails, `${pct(s.machinesWithHighFails, s.machines)} of the fleet`, s.machinesWithHighFails ? 'bad' : 'ok'],
    ['MCP servers in use', s.distinctServers, `${s.serverInstalls} installs in total`],
    ['Unapproved (shadow) servers', s.shadowServers ?? '—', s.shadowServers === null ? 'no approved list given' : `on ${plural(s.machinesWithShadow, 'machine')}`, s.shadowServers ? 'warn' : ''],
    ['Known-vulnerable packages', s.vulnerablePackages, `on ${plural(s.machinesWithVulnerable, 'machine')}`, s.vulnerablePackages ? 'bad' : 'ok'],
    ['Secrets reused across machines', s.reusedSecrets ?? '—', s.reusedSecrets === null ? 'needs MCPREADY_FLEET_KEY at scan time' : `checked on ${plural(s.machinesWithSecretFingerprints, 'machine')}`, s.reusedSecrets ? 'bad' : ''],
    ['Reachable from the network', s.machinesExposedOnNetwork, 'machines with an open MCP server', s.machinesExposedOnNetwork ? 'bad' : 'ok'],
    ['Agent skills', s.skills, 'distinct skills installed'],
  ];
  return t.map(([k, v, sub, tone = '']) => `<div class="tile ${tone}"><div class="v">${esc(v)}</div><div class="k">${esc(k)}</div><div class="sub">${esc(sub)}</div></div>`).join('');
}

export function renderFleetHtml(f, { preparedFor, assessor } = {}) {
  const s = f.summary;
  const acts = actions(f);
  const headline = !s.machines ? 'No machine reports were included.'
    : s.machinesWithHighFails ? `${s.machinesWithHighFails} of ${s.machines} machines (${pct(s.machinesWithHighFails, s.machines)}) ${s.machinesWithHighFails === 1 ? 'has' : 'have'} at least one serious AI-tool security problem.`
      : `None of the ${plural(s.machines, 'machine')} scanned has a serious AI-tool security problem.`;

  const serverRows = f.servers.map((x) => `<tr data-q="${esc([x.key, ...x.names, ...x.clients, ...x.machines].join(' ').toLowerCase())}">
    <td><b>${esc(x.package?.name || x.key.replace(/^\w+:/, ''))}</b><div class="sub mono">${esc(x.key)}${x.names.length ? ` · named ${esc(x.names.slice(0, 3).join(', '))}` : ''}</div></td>
    <td class="num">${x.machineCount}<div class="sub">${pct(x.machineCount, s.machines)}</div></td>
    <td>${esc(x.clients.join(', '))}</td>
    <td class="mono">${esc(x.versions.join(', ') || (x.transport === 'http' ? 'remote' : '—'))}${x.unpinnedOn.length ? `<div class="sub">unpinned on ${x.unpinnedOn.length}</div>` : ''}</td>
    <td>${x.approved === true ? '<span class="pill ok">Approved</span>' : x.approved === false ? '<span class="pill warn">Not approved</span>' : '<span class="sub">—</span>'}</td>
    <td>${x.advisories.length ? x.advisories.map((a) => `<span class="pill bad">${esc(a.id)}</span> <a href="${esc(a.ref)}">${esc(a.summary)}</a>${a.uncertain ? ' <span class="sub">(version unconfirmed)</span>' : ''}`).join('<br>') : '<span class="sub">none known</span>'}</td>
    <td><details><summary>${x.machineCount}</summary>${names(x.machines, 50)}</details></td></tr>`).join('');

  const checkRows = f.checks.map((c) => {
    const plain = IMPACT[c.id];
    return `<tr data-q="${esc([c.id, c.title, ...c.fail, ...c.warn].join(' ').toLowerCase())}">
    <td><b>${esc(plain?.problem || c.title)}</b><div class="sub">${esc(c.id)} · ${esc(c.severity)} severity</div></td>
    <td class="num ${c.fail.length ? 'badt' : ''}">${c.fail.length}</td><td class="num">${c.warn.length}</td>
    <td class="num">${pct(c.machineCount, s.machines)}</td>
    <td>${esc(plain?.impact || '')}<details><summary>Affected items</summary><ul class="mono">${c.details.map((d) => `<li>${esc(d)}</li>`).join('')}</ul>${c.more ? `<p class="sub">…and ${c.more} more in the JSON report.</p>` : ''}<p><b>Fix:</b> ${esc(CHECK_BY_ID[c.id]?.fix || '')}</p></details></td></tr>`;
  }).join('');

  const machineRows = f.machines.map((m) => `<tr data-q="${esc([m.name, m.platform, ...m.clients, ...m.fail].join(' ').toLowerCase())}">
    <td><b>${esc(m.name)}</b><div class="sub">${esc(m.platform || '')} · ${esc(day(m.finishedAt))}</div></td>
    <td class="num grade g-${esc(m.grade)}">${esc(m.grade ?? '—')}</td>
    <td class="num ${m.highFails ? 'badt' : ''}">${m.highFails}</td><td class="num">${m.fail.length}</td><td class="num">${m.warn.length}</td>
    <td class="num">${m.serverCount}</td><td class="num">${m.skillCount}</td><td class="num">${m.ruleFileCount}</td>
    <td>${esc(m.clients.join(', '))}</td>
    <td>${m.signed ? `<span class="pill ok" title="${esc(m.keyId)}">Signed${m.signer ? ` · ${esc(m.signer)}` : ''}</span>` : m.verified ? '<span class="pill">Fingerprint OK</span>' : `<span class="pill bad">${esc(m.problem || 'Unverified')}</span>`}</td></tr>`).join('');

  const reused = f.reusedSecrets.length ? `<table><thead><tr><th>Secret</th><th class="num">Machines</th><th>Where</th></tr></thead><tbody>${f.reusedSecrets.map((r) => `<tr><td><b>${esc(r.label)}</b><div class="sub mono">${esc(r.masked)}</div></td><td class="num">${r.machineCount}</td><td><ul class="mono">${r.where.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></td></tr>`).join('')}</tbody></table>`
    : `<p>${s.reusedSecrets === null ? 'Not checked. To find secrets copied between machines, set the same <code>MCPREADY_FLEET_KEY</code> on every machine when running <code>mcpready local</code>. Only a keyed fingerprint of each secret is stored; the secret itself never leaves the machine.' : 'No secret appears on more than one machine.'}</p>`;

  const skills = f.skills.length ? `<table><thead><tr><th>Skill</th><th class="num">Machines</th><th>Where</th></tr></thead><tbody>${f.skills.slice(0, 60).map((k) => `<tr data-q="${esc([k.name, ...k.machines].join(' ').toLowerCase())}"><td>${esc(k.name)}</td><td class="num">${k.machineCount}</td><td>${names(k.machines)}</td></tr>`).join('')}</tbody></table>` : '<p>No agent skills found.</p>';
  const rules = f.ruleFiles.length ? `<p>${f.ruleFiles.map((r) => `${esc(r.tool)}: ${plural(r.files, 'file')} on ${plural(r.machineCount, 'machine')}`).join(' · ')}</p>` : '<p>No AI rule files found in the scanned folders.</p>';
  const skipped = f.meta.skipped.length ? `<div class="lbl">Reports left out</div><ul>${f.meta.skipped.map((x) => `<li><span class="mono">${esc(x.file)}</span>: ${esc(x.reason)}</li>`).join('')}</ul>` : '';

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI tool and MCP fleet audit — ${esc(f.meta.fleetId)}</title>
<style>
:root{--fg:#1b1f24;--sub:#5b6470;--line:#e3e6ea;--bg:#fff;--soft:#f6f7f9;--bad:#b42318;--badbg:#fef3f2;--warn:#b54708;--warnbg:#fffaeb;--ok:#067647;--okbg:#ecfdf3;--acc:#1f4fd1}
@media (prefers-color-scheme:dark){:root{--fg:#e6e8eb;--sub:#9aa3ad;--line:#2e343b;--bg:#121418;--soft:#1a1d22;--badbg:#3a1714;--warnbg:#3a2a10;--okbg:#0f2a1c;--bad:#ff8a80;--warn:#ffb74d;--ok:#6fdc9a;--acc:#8fb0ff}}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--fg);background:var(--bg)}
main{max-width:1180px;margin:0 auto;padding:32px 24px 64px}h1{font-size:28px;margin:0 0 4px}h2{font-size:20px;margin:40px 0 12px;padding-top:8px;border-top:1px solid var(--line)}
.sub{color:var(--sub);font-size:13px}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}.lbl{font-weight:600;margin:16px 0 6px}
.cover{display:flex;justify-content:space-between;gap:24px;flex-wrap:wrap;border-bottom:3px solid var(--fg);padding-bottom:16px}
.headline{font-size:19px;font-weight:600;margin:20px 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:12px}.tile{border:1px solid var(--line);border-radius:10px;padding:14px;background:var(--soft)}
.tile .v{font-size:28px;font-weight:700}.tile .k{font-weight:600}.tile.bad{background:var(--badbg);border-color:var(--bad)}.tile.bad .v{color:var(--bad)}.tile.warn{background:var(--warnbg)}.tile.ok .v{color:var(--ok)}
ol.acts{padding-left:22px}ol.acts li{margin:6px 0}.t-crit::marker{color:var(--bad);font-weight:700}.t-high::marker{color:var(--warn);font-weight:700}
.tw{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}th,td{border-bottom:1px solid var(--line);padding:8px;text-align:left;vertical-align:top}th{font-size:12.5px;color:var(--sub);text-transform:uppercase;letter-spacing:.03em}
td.num,th.num{text-align:right;white-space:nowrap}.badt{color:var(--bad);font-weight:700}
.pill{display:inline-block;border:1px solid var(--line);border-radius:99px;padding:1px 8px;font-size:12px;white-space:nowrap}.pill.ok{color:var(--ok);background:var(--okbg);border-color:var(--ok)}.pill.warn{color:var(--warn);background:var(--warnbg);border-color:var(--warn)}.pill.bad{color:var(--bad);background:var(--badbg);border-color:var(--bad)}
.grade{font-weight:700}.g-F,.g-D{color:var(--bad)}.g-A{color:var(--ok)}
input.filter{width:100%;max-width:360px;padding:7px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);margin:0 0 10px}
details summary{cursor:pointer;color:var(--acc)}ul{margin:6px 0;padding-left:20px}a{color:var(--acc)}
.kv th{width:220px;text-transform:none;font-size:14px;color:var(--fg)}
@media print{.no-print{display:none}main{padding:0}h2{break-after:avoid}tr{break-inside:avoid}.tile{break-inside:avoid}a{color:inherit}}
</style></head><body><main>
<header class="cover">
  <div><div class="sub">AI tool and MCP security · fleet audit</div><h1>${esc(preparedFor || 'Company-wide AI tool audit')}</h1>
  <div class="sub">${plural(s.machines, 'machine')} · scans from ${esc(day(f.meta.period?.from))} to ${esc(day(f.meta.period?.to))}${assessor ? ` · prepared by ${esc(assessor)}` : ''}</div></div>
  <div class="sub mono">${esc(f.meta.fleetId)}<br>${esc(day(f.meta.createdAt))}</div>
</header>

<section aria-labelledby="h-sum"><p class="headline" id="h-sum">${esc(headline)}</p>
<div class="tiles">${tiles(f)}</div>
<h2>What to do first</h2>
${acts.length ? `<ol class="acts">${acts.map((a) => `<li class="t-${a.tone}">${esc(a.text)}${a.who.length ? `<div class="sub">${names(a.who, 8)}</div>` : ''}</li>`).join('')}</ol>` : '<p>Nothing urgent. Keep scanning on a schedule so new AI tools are caught as they appear.</p>'}
</section>

<section><h2>MCP servers in use</h2>
<p class="sub">Every MCP server configured in an AI tool on any scanned machine. ${f.meta.approvedList ? 'Servers not on the approved list are shadow MCP.' : 'Pass --approved approved.json to mark which ones the company has approved.'}</p>
<input class="filter no-print" type="search" placeholder="Filter servers, clients or machines" data-filter="srv" aria-label="Filter servers">
<div class="tw"><table id="srv"><thead><tr><th>Server</th><th class="num">Machines</th><th>AI tools</th><th>Versions</th><th>Approved</th><th>Known vulnerabilities</th><th>Where</th></tr></thead><tbody>${serverRows || '<tr><td colspan="7">No MCP servers configured on any machine.</td></tr>'}</tbody></table></div>
</section>

<section><h2>Problems across the fleet</h2>
<input class="filter no-print" type="search" placeholder="Filter problems or machines" data-filter="chk" aria-label="Filter problems">
<div class="tw"><table id="chk"><thead><tr><th>Problem</th><th class="num">Failing</th><th class="num">Warnings</th><th class="num">Fleet</th><th>Why it matters</th></tr></thead><tbody>${checkRows || '<tr><td colspan="5">No check failed or warned on any machine.</td></tr>'}</tbody></table></div>
</section>

<section><h2>Secrets copied between machines</h2>${reused}</section>

<section><h2>Machines</h2>
<input class="filter no-print" type="search" placeholder="Filter machines" data-filter="mac" aria-label="Filter machines">
<div class="tw"><table id="mac"><thead><tr><th>Machine</th><th class="num">Grade</th><th class="num">Serious</th><th class="num">Failing</th><th class="num">Warnings</th><th class="num">Servers</th><th class="num">Skills</th><th class="num">Rule files</th><th>AI tools</th><th>Report</th></tr></thead><tbody>${machineRows}</tbody></table></div>
</section>

<section><h2>Agent skills and AI rule files</h2>
<div class="lbl">Rule files by tool</div>${rules}
<div class="lbl">Skills by how widely they are installed</div>
<input class="filter no-print" type="search" placeholder="Filter skills" data-filter="skl" aria-label="Filter skills">
<div class="tw" id="skl">${skills}</div>
</section>

<section><h2>Method and integrity</h2>
<table class="kv">
<tr><th scope="row">Fleet report ID</th><td class="mono">${esc(f.meta.fleetId)}</td></tr>
<tr><th scope="row">SHA-256</th><td class="mono">${esc(f.meta.sha256)}</td></tr>
<tr><th scope="row">Digital signature</th><td>${f.signature ? esc(describeSignature(f.signature)) : 'Not signed.'}</td></tr>
<tr><th scope="row">Machine reports</th><td>${f.meta.inputs} file(s) read · ${s.machines} included · ${s.signedReports} signed${f.meta.replaced.length ? ` · ${f.meta.replaced.length} older duplicate(s) replaced by the newest report per machine` : ''}${f.meta.allowUnverified ? ' · <b>unverified reports were allowed</b>' : ''}</td></tr>
<tr><th scope="row">How it was made</th><td>Each machine ran <code>mcpready local</code>, which reads AI tool configs, skills and rule files on that machine only. This report combines those results; it did not contact any machine. Secret values never leave a machine: at most a keyed fingerprint does.</td></tr>
<tr><th scope="row">Limits</th><td>Covers the AI tools, folders and advisories that mcpready ${esc(f.meta.tool.replace(/^mcpready /, ''))} knows about, on the machines that sent a report. Machines that did not report are not included.</td></tr>
</table>
${skipped}
<p class="sub">Check that the JSON fleet report is unaltered with <code>mcpready verify fleet.json</code>${f.signature ? ' and who signed it with <code>--public-key</code>' : ''}.</p>
</section>
</main>
<script>
for (const box of document.querySelectorAll('[data-filter]')) {
  const root = document.getElementById(box.dataset.filter);
  box.addEventListener('input', () => { const q = box.value.trim().toLowerCase(); for (const tr of root.querySelectorAll('tr[data-q]')) tr.hidden = q && !tr.dataset.q.includes(q); });
}
addEventListener('beforeprint', () => document.querySelectorAll('details').forEach((d) => { d.dataset.wasOpen = d.open; d.open = true; }));
addEventListener('afterprint', () => document.querySelectorAll('details').forEach((d) => { d.open = d.dataset.wasOpen === 'true'; }));
</script>
</body></html>`;
}

export function renderFleetTerminal(f) {
  const s = f.summary;
  const lines = [
    '',
    `  Fleet audit ${f.meta.fleetId}  ·  ${plural(s.machines, 'machine')}${f.meta.skipped.length ? `  ·  ${f.meta.skipped.length} report(s) left out` : ''}`,
    '',
    `  Machines with serious problems   ${s.machinesWithHighFails} of ${s.machines} (${pct(s.machinesWithHighFails, s.machines)})`,
    `  MCP servers in use               ${s.distinctServers} distinct, ${s.serverInstalls} installs`,
    `  Unapproved (shadow) servers      ${s.shadowServers ?? 'no approved list (--approved)'}`,
    `  Known-vulnerable packages        ${s.vulnerablePackages}${s.vulnerablePackages ? ` on ${plural(s.machinesWithVulnerable, 'machine')}` : ''}`,
    `  Secrets reused across machines   ${s.reusedSecrets ?? 'not checked (set MCPREADY_FLEET_KEY when scanning)'}`,
    `  Reachable from the network       ${s.machinesExposedOnNetwork}`,
    '',
  ];
  const acts = actions(f);
  if (acts.length) {
    lines.push('  What to do first');
    acts.slice(0, 8).forEach((a, i) => lines.push(`  ${i + 1}. ${a.text}`));
    lines.push('');
  }
  const top = f.servers.slice(0, 8);
  if (top.length) {
    lines.push('  MCP servers (riskiest first)');
    for (const x of top) lines.push(`    ${String(x.machineCount).padStart(4)}  ${x.key}${x.approved === false ? '  [not approved]' : ''}${x.advisories.length ? `  [${x.advisories.map((a) => a.id).join(', ')}]` : ''}`);
    lines.push('');
  }
  for (const k of f.meta.skipped) lines.push(`  ! left out ${k.file}: ${k.reason}`);
  if (f.signature) lines.push(`  ${describeSignature(f.signature)}`);
  return lines.join('\n');
}
