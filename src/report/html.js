// A self-contained HTML evidence report for security reviewers. One file,
// no external assets and no JavaScript at all: reports carry text from
// untrusted servers, so the page stays inert. Filters, the theme switch and
// folding sections are pure CSS. Prints cleanly to PDF with everything open.

import { CATEGORY_ORDER, CHECKS } from '../checks/registry.js';
import { OWASP_MCP, OWASP_GAPS, NSA_CSI, NIST, MAPPING } from '../checks/frameworks.js';
import { TYPES, TYPE_ORDER } from '../checks/types.js';
import { byPriority } from '../score.js';
import { describeSignature } from '../sign.js';

const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const STATUS_LABEL = { pass: 'Pass', fail: 'Fail', warn: 'Warning', info: 'Info', skip: 'Not run', accepted: 'Risk accepted' };
const date = (iso) => (iso ? new Date(iso).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : '');
const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
// Scanner messages say "3 tool(s)"; a report should say "3 tools".
const tidy = (s) => String(s ?? '').replace(/\b(\d+)((?: [a-z-]+){1,6})\((e?s)\)/gi, (_, n, w, suf) => `${n}${w}${n === '1' ? '' : suf}`);
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function link(href, text) {
  return `<a href="${esc(href)}">${esc(text)}</a>`;
}

function badge(status) {
  return `<span class="badge s-${esc(status)}">${esc(STATUS_LABEL[status] || status)}</span>`;
}

function typeChip(type) {
  return `<span class="type t-${esc(type)}">${esc(TYPES[type]?.label || type)}</span>`;
}

function sevChip(sev) {
  return `<span class="sev v-${esc(sev)}">${esc(sev)}</span>`;
}

function frameworksCell(r) {
  const parts = [];
  if (r.frameworks.owasp.length) parts.push(`<div><b>OWASP MCP:</b> ${r.frameworks.owasp.map((o) => `${esc(o)} ${esc(OWASP_MCP.items[o])}`).join('; ')}</div>`);
  if (r.frameworks.nsa.length) parts.push(`<div><b>NSA CSI:</b> ${r.frameworks.nsa.map((n) => `“${esc(n)}”`).join('; ')}</div>`);
  if (r.frameworks.nist.length) parts.push(`<div><b>NIST 800-53:</b> ${r.frameworks.nist.map((c) => `${esc(c)} ${esc(NIST.controls[c])}`).join('; ')}</div>`);
  return parts.join('');
}

// ── Grade ring ────────────────────────────────────────────────────────────
function gradeTone(grade) {
  if (grade === 'A' || grade === 'B') return 'good';
  if (grade === 'C') return 'mid';
  if (grade === 'D' || grade === 'F') return 'bad';
  return 'none';
}

function ring(score) {
  const C = 2 * Math.PI * 52;
  const len = score.value === null ? 0 : (Math.max(0, Math.min(100, score.value)) / 100) * C;
  return `<svg class="ring" viewBox="0 0 120 120" role="img" aria-label="Grade ${esc(score.grade)}${score.value !== null ? `, ${esc(score.value)} out of 100` : ''}">
  <circle cx="60" cy="60" r="52" class="track"/>
  <circle cx="60" cy="60" r="52" class="arc" stroke-dasharray="${len.toFixed(1)} ${C.toFixed(1)}" transform="rotate(-90 60 60)"/>
  <text x="60" y="64" class="g" text-anchor="middle">${esc(score.grade)}</text>
  <text x="60" y="88" class="v" text-anchor="middle">${score.value !== null ? `${esc(score.value)}/100` : 'not scored'}</text>
</svg>`;
}

// ── Affected items: "where → field: what — "excerpt"" becomes chips ───────
export function itemHtml(d) {
  let text = String(d);
  let hidden = '';
  const h = text.match(/^([^]*?)\s*— hidden text reads: "([^]*)"$/);
  if (h) { text = h[1]; hidden = h[2]; }
  let excerpt = '';
  const ex = text.match(/^([^]*?) — "([^]*)"$/);
  if (ex) { text = ex[1]; excerpt = ex[2]; }
  let body;
  const loc = text.match(/^(.+?) → (.+?): (.+)$/s);
  if (loc) body = `<code class="subj">${esc(loc[1])}</code> <span class="field">${esc(loc[2])}</span> ${esc(tidy(loc[3]))}`;
  else {
    const simple = text.match(/^([^\s:]{2,80}?): (.+)$/s);
    body = simple ? `<code class="subj">${esc(simple[1])}</code> ${esc(tidy(simple[2]))}` : esc(tidy(text));
  }
  return `<li>${body}${excerpt ? ` <q class="ex">${esc(excerpt)}</q>` : ''}${hidden ? ` <span class="hidtag">hidden text</span>` : ''}</li>`;
}

export function hiddenPayloads(r) {
  return (r.details || []).map((d) => String(d).match(/— hidden text reads: "([^]*)"$/)?.[1]).filter(Boolean);
}

export function reproHtml(lines) {
  const code = esc(lines.join('\n')).replace(/\$(?:\{)?[A-Z][A-Z0-9_]*\}?|&lt;value&gt;/g, (m) => `<mark>${m}</mark>`);
  return `<div class="term"><div class="termbar"><span></span><span></span><span></span><b>BASH · REPRODUCE</b><i>placeholders like <mark>$MCP_TOKEN</mark> stand in for secrets</i></div><pre class="repro">${code}</pre></div>`;
}

function finding(r) {
  const payloads = hiddenPayloads(r);
  const items = r.details.length
    ? `<div class="lbl">Affected (${r.details.length})</div><ul class="items">${r.details.slice(0, 8).map(itemHtml).join('')}</ul>${r.details.length > 8 ? `<details class="more"><summary>${r.details.length - 8} more</summary><ul class="items">${r.details.slice(8, 60).map(itemHtml).join('')}${r.details.length > 60 ? `<li>…and ${r.details.length - 60} more in the JSON report</li>` : ''}</ul></details>` : ''}` : '';
  const callout = payloads.length
    ? `<div class="hidden-callout" role="note"><div class="hc-head">Hidden instruction found: invisible to people, read by the AI</div>${payloads.slice(0, 3).map((p) => `<div class="hc-text">${esc(p)}</div>`).join('')}</div>` : '';
  const acceptance = r.acceptance
    ? `<div class="note accepted"><b>Risk accepted</b> by ${esc(r.acceptance.approvedBy || r.acceptance.owner)} (owner ${esc(r.acceptance.owner)}) until ${esc(r.acceptance.expires)}. Reason: ${esc(r.acceptance.reason)}</div>`
    : r.acceptanceExpired ? `<div class="note expired"><b>Risk acceptance expired</b> on ${esc(r.acceptanceExpired.expires)} (owner ${esc(r.acceptanceExpired.owner)}). It no longer applies.</div>` : '';
  const evidence = r.evidence?.length ? `<h4>Observed evidence</h4><ul class="mono">${r.evidence.map((e) => `<li>${esc(e)}</li>`).join('')}</ul>` : '';
  const reproduce = r.reproduce?.length ? `<h4>Reproduce</h4>${reproHtml(r.reproduce)}` : '';
  return `<article class="finding st-${esc(r.status)}" id="${esc(r.id)}" data-type="${esc(r.type)}" data-sev="${esc(r.severity)}">
  <header class="fhead">${badge(r.status)} ${sevChip(r.severity)} ${typeChip(r.type)} <h3>${esc(r.title)}</h3> <span class="id">${esc(r.id)}</span></header>
  <p class="msg">${esc(tidy(r.message))}</p>
  ${callout}
  ${acceptance}
  ${items}
  <div class="fix"><b>How to fix</b> ${esc(r.fix)}</div>
  <details class="ev"><summary>Evidence, reproduce and standards</summary>
    ${evidence}
    ${reproduce}
    <table class="kv">
      <tr><th>Confidence</th><td>${esc(r.confidence)}${r.confidence !== 'high' ? ': confirm manually before acting' : ''}</td></tr>
      ${r.limits ? `<tr><th>What this check cannot tell you</th><td>${esc(r.limits)}</td></tr>` : ''}
      <tr><th>Primary reference</th><td>${link(r.ref, r.ref)}</td></tr>
      <tr><th>Related requirements</th><td>${frameworksCell(r) || 'None mapped'}</td></tr>
    </table>
  </details>
</article>`;
}

// ── Sections ──────────────────────────────────────────────────────────────
const AUTH_TESTS = ['MCP-A01', 'MCP-A02', 'MCP-A03', 'MCP-A04', 'MCP-A05', 'MCP-A06', 'MCP-A07', 'MCP-A08', 'MCP-A09', 'MCP-A10', 'MCP-A11', 'MCP-A12', 'MCP-X01', 'MCP-X02', 'MCP-X03'];

function authSection(results) {
  const rows = AUTH_TESTS.map((id) => results.find((r) => r.id === id)).filter(Boolean);
  if (!rows.length) return '';
  const ran = rows.filter((r) => r.status !== 'skip');
  const failed = ran.filter((r) => r.status === 'fail').length;
  const out = [];
  for (const r of rows) {
    const prev = out[out.length - 1];
    if (r.status === 'skip' && prev?.skip && prev.message === r.message) { prev.ids.push(r.id); continue; }
    out.push(r.status === 'skip' ? { skip: true, message: r.message, ids: [r.id], title: r.title } : r);
  }
  const body = out.map((r) => (r.skip
    ? `<tr><td class="mono">${esc(r.ids.length > 2 ? `${r.ids[0]} … ${r.ids[r.ids.length - 1]}` : r.ids.join(', '))}</td><td>${r.ids.length === 1 ? esc(r.title) : `${r.ids.length} checks`}</td><td>${badge('skip')}</td><td>${esc(r.message)}</td></tr>`
    : `<tr><td class="mono nowrap"><a href="#${esc(r.id)}">${esc(r.id)}</a></td><td>${esc(r.title)}</td><td>${badge(r.status)}</td><td>${esc(tidy(r.message))}${r.evidence?.length ? `<div class="mono sub">${esc(r.evidence[0])}</div>` : ''}</td></tr>`)).join('');
  return `<section id="auth"><h2>Authentication and authorization tests</h2>
<p>${ran.length} of ${rows.length} tests ran${ran.length ? `; ${failed} failed` : ''}. Tests that did not run are listed with the reason, and under “Not tested” below.</p>
<div class="tw"><table class="grid"><thead><tr><th>ID</th><th>Test</th><th>Result</th><th>Observed</th></tr></thead><tbody>${body}</tbody></table></div></section>`;
}

function untestedSection(results, profile) {
  const groups = new Map();
  for (const r of results.filter((x) => x.status === 'skip')) {
    if (!groups.has(r.message)) groups.set(r.message, []);
    groups.get(r.message).push(r.id);
  }
  const na = [...groups].filter(([msg]) => msg.startsWith('Not applicable'));
  const skipped = [...groups].filter(([msg]) => !msg.startsWith('Not applicable'));
  const gaps = Object.entries(OWASP_GAPS).map(([code, why]) => `<li><b>OWASP ${esc(code)} ${esc(OWASP_MCP.items[code])}</b>: ${esc(why)}</li>`);
  const li = ([msg, ids]) => `<li><b class="mono">${esc(ids.join(', '))}</b>: ${esc(msg)}</li>`;
  return `<section id="untested"><h2>Not tested</h2>
<ul>
  ${skipped.map(li).join('')}
  ${gaps.join('')}
  <li><b>Behaviour inside tools</b>: business logic, per-record authorization, injection and SSRF in tool arguments, and data handling need code review or manual testing.</li>
</ul>
${na.length ? `<h3>Not applicable to the ${esc(profile?.title?.toLowerCase() || 'chosen')} profile</h3><ul>${na.map(li).join('')}</ul>` : ''}</section>`;
}

// Status of one OWASP category in this report.
function owaspState(code, results) {
  const related = results.filter((r) => r.frameworks.owasp.includes(code));
  const mapped = CHECKS.filter((c) => MAPPING[c.id]?.owasp.includes(code));
  const ran = related.filter((r) => r.status !== 'skip');
  if (!mapped.length) return { state: 'manual', label: 'Not assessed: manual review', note: OWASP_GAPS[code] || '', related };
  if (!related.length) {
    const where = mapped.some((c) => /^MCP-[CNK]/.test(c.id)) ? 'mcpready local' : 'mcpready scan';
    return { state: 'other', label: 'Other scan type', note: `Covered by ${mapped.map((c) => c.id).join(', ')} in ${where}.`, related };
  }
  if (!ran.length) return { state: 'notrun', label: 'Not run', note: 'The relevant checks did not run in this scan.', related };
  const f = ran.filter((r) => r.status === 'fail').length;
  const w = ran.filter((r) => r.status === 'warn').length;
  if (f) return { state: 'fail', label: `Flagged: ${f} failed`, note: `${plural(ran.length, 'check')} ran.`, related };
  if (w) return { state: 'warn', label: `Review: ${plural(w, 'warning')}`, note: `${plural(ran.length, 'check')} ran.`, related };
  return { state: 'pass', label: 'No issues found', note: `${plural(ran.length, 'check')} ran.`, related };
}

function owaspGrid(results) {
  const tiles = Object.entries(OWASP_MCP.items).map(([code, name]) => {
    const s = owaspState(code, results);
    return `<div class="ow o-${s.state}"><div class="oc">${esc(code)}</div><div class="on">${esc(name)}</div><div class="ol">${esc(s.label)}</div>${s.related.length ? `<div class="oids">${s.related.map((r) => `<a href="#${esc(r.id)}" class="s-${esc(r.status)}">${esc(r.id)}</a>`).join(' ')}</div>` : ''}${s.note ? `<div class="sub">${esc(s.note)}</div>` : ''}</div>`;
  });
  const legend = [['fail', 'Flagged'], ['warn', 'Review'], ['pass', 'No issues'], ['notrun', 'Not run here'], ['manual', 'Manual review only']]
    .map(([k, l]) => `<span><i class="o-${k}"></i>${l}</span>`).join('');
  return `<div class="owgrid">${tiles.join('')}</div><div class="legend">${legend}</div>`;
}

function categoryStrip(results) {
  const cats = CATEGORY_ORDER.filter((c) => results.some((r) => r.category === c));
  return `<nav class="cats" aria-label="Results by category">${cats.map((cat) => {
    const rs = results.filter((r) => r.category === cat);
    const fail = rs.filter((r) => r.status === 'fail');
    const warn = rs.filter((r) => r.status === 'warn');
    const ran = rs.filter((r) => r.status !== 'skip');
    const first = fail[0] || warn[0];
    const tone = fail.length ? 'fail' : warn.length ? 'warn' : ran.length ? 'pass' : 'skip';
    const mark = fail.length ? `${fail.length} failed${warn.length ? ` · ${warn.length} to review` : ''}` : warn.length ? `${warn.length} to review` : ran.length ? '✓ all clear' : 'not run';
    return `<a class="cat c-${tone}" href="#${first ? esc(first.id) : `cat-${slug(cat)}`}"><span class="cn">${esc(cat)}</span><span class="cm">${esc(mark)}</span></a>`;
  }).join('')}</nav>`;
}

// One card per AI tool config, each server with a status dot.
function inventoryCards(meta, results) {
  const flagged = results.filter((r) => r.status === 'fail' || r.status === 'warn');
  const stateOf = (file, name) => {
    const re = new RegExp(`${reEsc(file)} → ${reEsc(name)}(?=$|[ :(·])`);
    const hits = flagged.filter((r) => r.details.some((d) => re.test(String(d))));
    return { tone: hits.some((r) => r.status === 'fail') ? 'fail' : hits.length ? 'warn' : 'ok', ids: hits.map((r) => r.id) };
  };
  const cards = (meta.inventory || []).map((f) => {
    const rows = f.error
      ? `<div class="srv err">Could not parse: ${esc(f.error)}</div>`
      : f.servers.length ? f.servers.map((s) => {
        const st = stateOf(f.file, s.name);
        return `<div class="srv"><i class="dot d-${st.tone}" title="${esc(st.ids.join(', ') || 'no issues')}"></i><b>${esc(s.name)}</b> <span class="tp">${esc(s.transport)}</span>${s.disabled ? ' <span class="tp">disabled</span>' : ''}${st.ids.length ? ` <span class="sids">${st.ids.map((id) => `<a href="#${esc(id)}">${esc(id)}</a>`).join(' ')}</span>` : ''}<div class="mono sub tgt">${esc(s.target)}</div></div>`;
      }).join('') : '<div class="srv sub">No servers configured.</div>';
    return `<div class="tool"><div class="th"><b>${esc(f.client)}</b> <span class="scope sc-${esc(slug(f.scope))}">${esc(f.scope)}</span></div><div class="mono sub path">${esc(f.file)}</div>${rows}</div>`;
  });
  const pathState = (ids, needle) => {
    const hits = flagged.filter((r) => ids.includes(r.id) && r.details.some((d) => String(d).includes(needle)));
    return { tone: hits.some((r) => r.status === 'fail') ? 'fail' : hits.length ? 'warn' : 'ok', ids: hits.map((r) => r.id) };
  };
  const skills = meta.skills?.length ? `<div class="tool"><div class="th"><b>Agent skills</b> <span class="scope">${meta.skills.length}</span></div>${meta.skills.slice(0, 12).map((k) => {
    const st = pathState(['MCP-K01', 'MCP-K02'], k.dir);
    return `<div class="srv"><i class="dot d-${st.tone}" title="${esc(st.ids.join(', ') || 'no issues')}"></i><b>${esc(k.name)}</b>${st.ids.length ? ` <span class="sids">${st.ids.map((id) => `<a href="#${esc(id)}">${esc(id)}</a>`).join(' ')}</span>` : ''}<div class="mono sub tgt">${esc(k.dir)}</div></div>`;
  }).join('')}${meta.skills.length > 12 ? `<div class="srv sub">…and ${meta.skills.length - 12} more</div>` : ''}</div>` : '';
  const rules = meta.ruleFiles?.length ? `<div class="tool"><div class="th"><b>AI rule files</b> <span class="scope">${meta.ruleFiles.length}</span></div>${meta.ruleFiles.slice(0, 12).map((k) => {
    const st = pathState(['MCP-K03', 'MCP-K04'], k.file);
    return `<div class="srv"><i class="dot d-${st.tone}" title="${esc(st.ids.join(', ') || 'no issues')}"></i><b>${esc(k.tool)}</b> <span class="tp">${esc(k.scope)}</span>${st.ids.length ? ` <span class="sids">${st.ids.map((id) => `<a href="#${esc(id)}">${esc(id)}</a>`).join(' ')}</span>` : ''}<div class="mono sub tgt">${esc(k.file)}</div></div>`;
  }).join('')}${meta.ruleFiles.length > 12 ? `<div class="srv sub">…and ${meta.ruleFiles.length - 12} more</div>` : ''}</div>` : '';
  if (!cards.length && !skills && !rules) return '<p>No AI tool configurations found.</p>';
  return `<div class="tools">${cards.join('')}${skills}${rules}</div>`;
}

const CSS = `
:root{--ink:#17202a;--muted:#5d6b78;--line:#dde3e9;--bg:#fff;--soft:#f5f7f9;--card:#fff;--fail:#c0262d;--fail-bg:#fdf1f1;--warn:#a85d00;--warn-bg:#fff6e6;--pass:#15803d;--pass-bg:#ecfaf1;--acc:#6941c6;--acc-bg:#f4f1fe;--info:#175cd3;--info-bg:#eef4ff;--term:#0f1720;--term-ink:#d7e1ea;--shadow:0 1px 2px rgba(16,24,40,.05),0 1px 3px rgba(16,24,40,.06)}
${['@media screen and (prefers-color-scheme:dark){:root:not(:has(#theme-flip:checked)){DARK}}', '@media screen and (prefers-color-scheme:light){:root:has(#theme-flip:checked){DARK}}'].join('\n').replace(/DARK/g, '--ink:#e5eaf0;--muted:#9aa7b4;--line:#2c3742;--bg:#0f141a;--soft:#161d25;--card:#131a21;--fail:#ff8a85;--fail-bg:#3a1618;--warn:#f5b85a;--warn-bg:#33240c;--pass:#6ee39b;--pass-bg:#10301e;--acc:#b9a4ff;--acc-bg:#241a40;--info:#8cb7ff;--info-bg:#15233c;--term:#0a0f14;--shadow:none')}
*{box-sizing:border-box}html{scroll-padding-top:16px;scroll-behavior:smooth}
body{font:14.5px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg);margin:0}
a{color:var(--info)}.vh{position:absolute;opacity:0;pointer-events:none;width:1px;height:1px}
.layout{display:grid;grid-template-columns:230px minmax(0,1fr);max-width:1240px;margin:0 auto}
.rail{position:sticky;top:0;align-self:start;height:100vh;overflow:auto;padding:28px 14px 20px 22px;border-right:1px solid var(--line)}
.rail .brand{font-weight:700;font-size:13px;letter-spacing:.02em;margin-bottom:2px}.rail .rid{font-family:ui-monospace,Menlo,monospace;font-size:11.5px;color:var(--muted);margin-bottom:16px}
.rail a{display:flex;justify-content:space-between;gap:8px;padding:6px 10px;margin:1px 0;border-radius:7px;color:var(--ink);text-decoration:none;font-size:13.5px}.rail a:hover{background:var(--soft)}
.rail a span{color:var(--muted);font-variant-numeric:tabular-nums}.rail a span.hot{color:var(--fail);font-weight:700}
.theme{display:inline-block;margin-top:18px;font-size:12.5px;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:4px 11px;cursor:pointer}#theme-flip:focus-visible~.layout .theme{outline:3px solid var(--info)}
main{padding:32px 36px 60px;min-width:0}h1{font-size:25px;margin:0 0 2px;letter-spacing:-.01em}h2{font-size:19px;margin:42px 0 12px;padding-bottom:8px;border-bottom:1px solid var(--line)}h3{font-size:15px;margin:0}h4{font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:14px 0 6px}
.sub{color:var(--muted);font-size:13px}.nowrap{white-space:nowrap}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;word-break:break-word}
.lbl{font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:12px 0 4px}
.hero{--gc:var(--muted);--gt:var(--soft);border:1px solid var(--line);border-radius:16px;padding:22px;background:linear-gradient(135deg,var(--gt),var(--bg) 70%);display:grid;grid-template-columns:150px minmax(0,1fr) minmax(220px,300px);gap:22px;align-items:center;box-shadow:var(--shadow)}
.hero.g-good{--gc:var(--pass);--gt:var(--pass-bg)}.hero.g-mid{--gc:var(--warn);--gt:var(--warn-bg)}.hero.g-bad{--gc:var(--fail);--gt:var(--fail-bg)}
.ring{width:150px;height:150px}.ring .track{fill:none;stroke:var(--line);stroke-width:10}.ring .arc{fill:none;stroke:var(--gc);stroke-width:10;stroke-linecap:round}.ring .g{font-size:46px;font-weight:800;fill:var(--gc)}.ring .v{font-size:12px;fill:var(--muted);font-weight:600}
.kicker{font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--gc)}.verdict{font-size:18px;font-weight:700;margin:6px 0}.target{overflow-wrap:anywhere}
.pills-row{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}.pill{display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:600;padding:3px 10px;border-radius:999px;background:var(--card);border:1px solid var(--line)}.pill.capped{border-color:var(--fail);color:var(--fail);background:var(--fail-bg)}.pill.signed{border-color:var(--pass);color:var(--pass);background:var(--pass-bg)}
.topfix{margin:16px 0 0;border:1px solid var(--line);border-left:4px solid var(--fail);border-radius:12px;padding:12px 16px;background:var(--card);box-shadow:var(--shadow)}.topfix h3{font-size:13px;text-transform:uppercase;letter-spacing:.05em;color:var(--fail);margin:0 0 6px}.topfix ol{margin:0;padding-left:20px}.topfix li{margin:5px 0;font-size:13.5px}.topfix .sub{display:block;margin-top:1px}
.decision{border-radius:12px;padding:14px 16px;border:1px solid var(--line);background:var(--card)}.decision .big{font-size:16px;font-weight:800}.decision.ok{border-color:var(--pass);background:var(--pass-bg)}.decision.bad{border-color:var(--fail);background:var(--fail-bg)}.decision ul{margin:8px 0 0 18px;padding:0;font-size:13px}
.meta{display:flex;flex-wrap:wrap;gap:6px 22px;margin:14px 2px 0;color:var(--muted);font-size:12.5px}.meta b{color:var(--ink);font-weight:600}
.cats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin:16px 0}.cat{display:flex;flex-direction:column;gap:2px;padding:9px 12px;border-radius:10px;border:1px solid var(--line);text-decoration:none;color:var(--ink);border-left-width:4px;background:var(--card)}
.cat .cn{font-weight:700;font-size:13px}.cat .cm{font-size:12px;color:var(--muted)}.c-fail{border-left-color:var(--fail)}.c-fail .cm{color:var(--fail);font-weight:700}.c-warn{border-left-color:var(--warn)}.c-warn .cm{color:var(--warn);font-weight:700}.c-pass{border-left-color:var(--pass)}.c-pass .cm{color:var(--pass)}.c-skip{opacity:.75}
.tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.tile{border:1px solid var(--line);border-radius:12px;padding:12px 14px;background:var(--card)}.tile .n{font-size:26px;font-weight:800;line-height:1.1}.tile.bad{border-color:var(--fail);background:var(--fail-bg)}.tile.bad .n{color:var(--fail)}
.badge{display:inline-block;font-size:11px;font-weight:700;padding:1px 8px;border-radius:999px;border:1px solid currentColor;white-space:nowrap}.s-fail{color:var(--fail)}.s-warn{color:var(--warn)}.s-pass{color:var(--pass)}.s-accepted{color:var(--acc)}.s-info{color:var(--info)}.s-skip{color:var(--muted)}
.sev{font-size:10.5px;font-weight:800;text-transform:uppercase;letter-spacing:.05em;padding:2px 7px;border-radius:5px}.v-high{background:var(--fail-bg);color:var(--fail)}.v-medium{background:var(--warn-bg);color:var(--warn)}.v-low{background:var(--info-bg);color:var(--info)}.v-info{background:var(--soft);color:var(--muted)}
.type{font-size:11px;font-weight:600;padding:2px 8px;border-radius:5px;white-space:nowrap;border:1px solid var(--line)}.t-vulnerability{color:var(--fail)}.t-conformance{color:var(--warn)}.t-hardening{color:var(--muted)}
.pills{display:flex;gap:6px;flex-wrap:wrap;margin:6px 0 4px}.pills label{font-size:13px;padding:5px 12px;border-radius:999px;border:1px solid var(--line);cursor:pointer;background:var(--card);user-select:none}.pills label span{color:var(--muted);margin-left:4px}
.pills input:checked+label{background:var(--ink);color:var(--bg);border-color:var(--ink)}.pills input:checked+label span{color:inherit;opacity:.75}.pills input:focus-visible+label{outline:3px solid var(--info);outline-offset:2px}
#findings:has(#f-vuln:checked) :is(.finding,.tgroup,.tdesc):not([data-type=vulnerability]),#findings:has(#f-conf:checked) :is(.finding,.tgroup,.tdesc):not([data-type=conformance]),#findings:has(#f-hard:checked) :is(.finding,.tgroup,.tdesc):not([data-type=hardening]),#findings:has(#f-high:checked) .finding:not([data-sev=high]),#findings:has(#f-high:checked) :is(.tgroup,.tdesc):not([data-has-high]){display:none}
.tgroup{margin:24px 0 2px;font-size:16px;display:flex;gap:8px;align-items:center}
.finding{border:1px solid var(--line);border-left:5px solid var(--line);border-radius:12px;padding:14px 18px;margin:12px 0;background:var(--card);box-shadow:var(--shadow)}.finding[data-sev=high]{border-left-color:var(--fail)}.finding[data-sev=medium]{border-left-color:var(--warn)}.finding[data-sev=low]{border-left-color:var(--info)}.finding.st-accepted{border-left-color:var(--acc)}
.fhead{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.fhead h3{flex:1 1 260px}.fhead .id{color:var(--muted);font-family:ui-monospace,Menlo,monospace;font-size:12px}.msg{margin:8px 0 4px;font-weight:500}
.items{list-style:none;margin:0;padding:0}.items li{padding:5px 0;border-top:1px dashed var(--line);font-size:13.5px}.items li:first-child{border-top:none}
.subj{font:12.5px ui-monospace,Menlo,monospace;background:var(--soft);border:1px solid var(--line);border-radius:5px;padding:0 5px;word-break:break-all}.field{font-size:11.5px;font-weight:600;color:var(--acc);background:var(--acc-bg);border-radius:5px;padding:1px 6px}
q.ex{display:block;margin:3px 0 0 2px;padding:3px 9px;border-left:3px solid var(--warn);background:var(--warn-bg);font:12.5px/1.45 ui-monospace,Menlo,monospace;quotes:none;word-break:break-word}.hidtag{font-size:11px;font-weight:700;color:var(--fail)}
.hidden-callout{margin:10px 0;border:1.5px solid var(--fail);border-radius:10px;background:var(--fail-bg);overflow:hidden}.hc-head{font-size:12px;font-weight:800;letter-spacing:.03em;text-transform:uppercase;color:var(--fail);padding:7px 12px;border-bottom:1px solid var(--fail)}.hc-text{font:600 14px/1.5 ui-monospace,Menlo,monospace;padding:9px 12px;color:var(--ink);word-break:break-word}.hc-text::before{content:"⚠ ";font-family:system-ui}
.fix{margin:10px 0 2px;padding:9px 12px;border-radius:8px;background:var(--pass-bg);font-size:13.5px}.fix b{color:var(--pass);margin-right:4px}
details>summary{cursor:pointer;color:var(--info);font-weight:600;font-size:13px}details.ev{margin-top:10px;border-top:1px solid var(--line);padding-top:8px}details.more summary{font-size:12.5px;margin-top:4px}
.term{border-radius:10px;overflow:hidden;border:1px solid #1f2b36;margin:4px 0}.termbar{display:flex;align-items:center;gap:6px;background:#1b2631;color:#9fb0c0;padding:6px 10px;font-size:11px}.termbar span{width:9px;height:9px;border-radius:50%;background:#3b4b5a}.termbar b{margin-left:6px;letter-spacing:.06em}.termbar i{margin-left:auto;font-style:normal;opacity:.8}
pre.repro{margin:0;background:var(--term);color:var(--term-ink);padding:12px 14px;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all}mark{background:#f5c04a33;color:#ffd479;border-radius:3px;padding:0 2px}
ul{margin:4px 0 0 18px;padding:0}li{margin:2px 0}
.tw{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:8px 0}th,td{text-align:left;vertical-align:top;padding:7px 9px;border-top:1px solid var(--line)}.kv th{width:230px;color:var(--muted);font-weight:500}.grid thead th{background:var(--soft);font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
tr.catrow td{background:var(--soft);font-weight:700;font-size:12.5px}
.note{border-radius:8px;padding:8px 11px;margin:8px 0;font-size:13px}.note.accepted{background:var(--acc-bg);border:1px solid var(--acc)}.note.expired{background:var(--warn-bg);border:1px solid var(--warn)}.gap{color:var(--warn);font-weight:600}
.owgrid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px}.ow{border-radius:10px;padding:10px 11px;border:1px solid var(--line);background:var(--card);font-size:12.5px;display:flex;flex-direction:column;gap:3px}.oc{font-weight:800;font-size:13px}.on{font-weight:600;line-height:1.3}.ol{font-weight:700;font-size:12px}.oids a{font:11px ui-monospace,Menlo,monospace;margin-right:3px}
.o-fail{border-color:var(--fail);background:var(--fail-bg)}.o-fail .ol{color:var(--fail)}.o-warn{border-color:var(--warn);background:var(--warn-bg)}.o-warn .ol{color:var(--warn)}.o-pass{border-color:var(--pass);background:var(--pass-bg)}.o-pass .ol{color:var(--pass)}.o-notrun,.o-other{background:var(--soft)}.o-notrun .ol,.o-other .ol{color:var(--muted)}.o-manual{background:repeating-linear-gradient(45deg,var(--soft),var(--soft) 6px,var(--bg) 6px,var(--bg) 12px)}.o-manual .ol{color:var(--muted)}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--muted);margin-top:8px}.legend i{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:5px;vertical-align:-1px;border:1px solid var(--line)}
.tools{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:10px}.tool{border:1px solid var(--line);border-radius:12px;padding:12px 14px;background:var(--card);box-shadow:var(--shadow)}.tool .th{display:flex;align-items:center;gap:8px}.path{margin:2px 0 8px;word-break:break-all}
.scope{font-size:11px;font-weight:600;padding:1px 8px;border-radius:999px;background:var(--soft);border:1px solid var(--line);color:var(--muted)}.sc-project{color:var(--acc);background:var(--acc-bg)}.sc-managed{color:var(--warn);background:var(--warn-bg)}
.srv{padding:6px 0;border-top:1px solid var(--line);font-size:13.5px}.srv.err{color:var(--warn)}.tgt{margin-left:16px;word-break:break-all}.tp{font-size:11px;padding:0 6px;border-radius:4px;border:1px solid var(--line);color:var(--muted)}.sids a{font:11px ui-monospace,Menlo,monospace}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px;vertical-align:0}.d-ok{background:var(--pass)}.d-warn{background:var(--warn)}.d-fail{background:var(--fail);box-shadow:0 0 0 3px var(--fail-bg)}
footer{margin-top:44px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:12px}
@media screen and (max-width:980px){.layout{grid-template-columns:minmax(0,1fr)}.rail{position:sticky;top:0;height:auto;z-index:3;background:var(--bg);border-right:none;border-bottom:1px solid var(--line);padding:8px 12px;display:flex;gap:4px;overflow-x:auto;white-space:nowrap}.rail .brand,.rail .rid{display:none}.rail a{flex:none;font-size:13px}.theme{margin:0 0 0 6px;flex:none}main{padding:22px 16px 48px}.hero{grid-template-columns:minmax(0,1fr);justify-items:stretch}.hero>*{min-width:0}.owgrid{grid-template-columns:repeat(2,minmax(0,1fr))}.tiles{grid-template-columns:minmax(0,1fr)}.cats{grid-template-columns:repeat(2,minmax(0,1fr))}.kv th{width:auto}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
@media print{
  :root{--ink:#000;--muted:#444;--line:#c8c8c8;--bg:#fff;--soft:#f3f3f3;--card:#fff;--shadow:none}
  @page{margin:14mm 12mm 16mm}
  body{font-size:10.5pt}.layout{display:block}.rail,.pills{display:none!important}main{padding:0}
  a{color:inherit;text-decoration:none}h2{break-after:avoid}
  .hero{background:none;break-inside:avoid;grid-template-columns:120px minmax(0,1fr) minmax(200px,260px)}.ring{width:120px;height:120px}.finding,.tool,.ow,.cat,.tile,.decision,tr{break-inside:avoid}
  #findings .finding,#findings .tgroup,#findings .tdesc{display:block!important}#findings .tgroup{display:flex!important}
  details::details-content{content-visibility:visible;display:block}details>summary{list-style:none;color:var(--muted)}details>summary::-webkit-details-marker{display:none}
  pre.repro{background:#f3f3f3;color:#000}mark{background:#ffe9a8;color:#000}.term{border-color:#ccc}.termbar{background:#e8e8e8;color:#333}
}`;

export function renderHtml(report, { preparedFor, assessor } = {}) {
  const { meta, results, score, gate, diff, notes } = report;
  const statusRank = { fail: 0, warn: 1, accepted: 2 };
  const issues = results.filter((r) => r.status === 'fail' || r.status === 'warn' || r.status === 'accepted')
    .sort((a, b) => statusRank[a.status] - statusRank[b.status] || byPriority(a, b));
  const count = (t) => issues.filter((r) => r.type === t).length;
  const highN = issues.filter((r) => r.severity === 'high').length;
  const pills = issues.length ? `<div class="pills" role="radiogroup" aria-label="Show findings">
  <input class="vh" type="radio" name="ff" id="f-all" checked><label for="f-all">All<span>${issues.length}</span></label>
  ${count('vulnerability') ? `<input class="vh" type="radio" name="ff" id="f-vuln"><label for="f-vuln">Vulnerabilities<span>${count('vulnerability')}</span></label>` : ''}
  ${count('conformance') ? `<input class="vh" type="radio" name="ff" id="f-conf"><label for="f-conf">Conformance<span>${count('conformance')}</span></label>` : ''}
  ${count('hardening') ? `<input class="vh" type="radio" name="ff" id="f-hard"><label for="f-hard">Hardening<span>${count('hardening')}</span></label>` : ''}
  ${highN ? `<input class="vh" type="radio" name="ff" id="f-high"><label for="f-high">High severity only<span>${highN}</span></label>` : ''}
</div>` : '';
  const findingsHtml = issues.length
    ? TYPE_ORDER.map((t) => {
      const list = issues.filter((r) => r.type === t);
      if (!list.length) return '';
      const openN = list.filter((r) => r.status !== 'accepted').length;
      const acc = list.length - openN;
      const hasHigh = list.some((r) => r.severity === 'high') ? ' data-has-high' : '';
      return `<h3 class="tgroup" data-type="${t}"${hasHigh}>${typeChip(t)} ${openN} open ${esc(openN === 1 ? TYPES[t].label.toLowerCase().replace(/^hardening$/, 'hardening recommendation') : TYPES[t].plural)}${acc ? `, ${acc} accepted` : ''}</h3><p class="sub tdesc" data-type="${t}"${hasHigh}>${esc(TYPES[t].description)}</p>${list.map(finding).join('\n')}`;
    }).join('\n')
    : '<p>No failures or warnings.</p>';
  const open = (t) => (score.open ? score.open[t].fail + score.open[t].warn : 0);
  const tiles = score.open
    ? `<div class="tiles">${TYPE_ORDER.map((t) => `<div class="tile ${t === 'vulnerability' && open(t) ? 'bad' : ''}"><div class="n">${open(t)}</div><div>${esc(open(t) === 1 ? TYPES[t].label : TYPES[t].plural.replace(/^./, (ch) => ch.toUpperCase()))}</div>${t === 'vulnerability' && score.open[t].high ? `<div class="sub">${score.open[t].high} high severity</div>` : `<div class="sub">${esc(TYPES[t].description.split(';')[0].replace(/\.$/, ''))}</div>`}</div>`).join('')}</div>`
    : '';
  const local = meta.kind === 'local';
  const title = local ? 'MCP security check: AI tools on a workstation' : 'MCP server security readiness report';
  const target = local ? `AI tools on ${meta.machine ? esc(meta.machine) : 'this computer'}: ${plural(meta.serverCount, 'MCP server')} in ${plural(meta.fileCount, 'config file')}` : esc(meta.target);
  const limits = [...new Set(results.filter((r) => r.status !== 'skip' && r.limits).map((r) => `${r.id}: ${r.limits}`))];
  const tone = gradeTone(score.grade);

  const decision = gate
    ? `<div class="decision ${gate.decision === 'PASS' ? 'ok' : 'bad'}"><div class="big">Policy decision: ${esc(gate.decision)}</div><div class="sub">Policy: ${esc(gate.policy)}</div>${gate.reasons.length ? `<ul>${gate.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>` : '<p class="sub">No blocking findings under this policy.</p>'}</div>`
    : '<div class="decision"><div class="big">No approval policy applied</div><div class="sub">Run with <code>--policy</code> to record an approve or block decision.</div></div>';

  const scope = local
    ? `<table class="kv"><tr><th>Scope</th><td>${target}</td></tr>${meta.project ? `<tr><th>Project folder</th><td class="mono">${esc(meta.project)}</td></tr>` : ''}<tr><th>Network</th><td>${meta.connected ? 'Configured servers were contacted (--connect)' : 'Nothing left the computer; only local ports were probed'}</td></tr></table>
       <h3 id="inventory" style="margin-top:18px">AI tools and what they connect to</h3><p class="sub">Each card is one configuration file. Dots show whether a server was flagged: <i class="dot d-fail"></i>failed <i class="dot d-warn"></i>to review <i class="dot d-ok"></i>no issues.</p>${inventoryCards(meta, results)}`
    : `<table class="kv"><tr><th>Target</th><td class="mono">${esc(meta.target)}</td></tr>${meta.serverInfo?.name ? `<tr><th>Server</th><td>${esc(meta.serverInfo.name)} ${esc(meta.serverInfo.version || '')}</td></tr>` : ''}${meta.protocolVersion ? `<tr><th>Protocol</th><td>${esc(meta.protocolVersion)} (${meta.mode === 'modern' ? 'stateless' : 'legacy initialize handshake'})</td></tr>` : ''}${meta.toolCount !== null && meta.toolCount !== undefined ? `<tr><th>Inspected</th><td>${plural(meta.toolCount, 'tool')}${meta.promptCount !== undefined ? `, ${plural(meta.promptCount, 'prompt')}, ${plural(meta.resourceCount, 'resource')}, ${plural(meta.resourceTemplateCount, 'resource template')}` : ''}</td></tr>` : ''}${meta.profile ? `<tr><th>Deployment profile</th><td><b>${esc(meta.profile.title)}</b>: ${esc(meta.profile.description)}</td></tr>` : ''}${meta.contactedHosts ? `<tr><th>Network</th><td>${meta.contactedHosts.length ? `Requests were sent only to ${meta.contactedHosts.map((h) => `<span class="mono">${esc(h)}</span>`).join(', ')}. No data was sent to any analysis service.` : 'No network requests (stdio server).'}</td></tr>` : ''}<tr><th>Test types</th><td>${meta.active ? 'Passive discovery plus active tests (invalid token, untrusted Origin, malformed input), run with the owner\'s permission' : 'Passive only: the requests any MCP client makes when it connects'}</td></tr>${meta.repo ? `<tr><th>Source repository</th><td class="mono">${esc(meta.repo)}</td></tr>` : ''}</table>`;

  const diffHtml = diff
    ? `<section id="changes"><h2>Changes since the previous report</h2><p>Compared with ${esc(diff.baselineReportId || diff.baselineFile)} from ${esc(date(diff.baselineDate))}${diff.sameTarget ? '' : ' (<b>different target</b>)'}: grade ${esc(diff.gradeFrom)} → ${esc(diff.gradeTo)}, ${diff.newFindings.length} new, ${diff.resolved.length} resolved, ${diff.unchanged} unchanged.</p>
       ${diff.newFindings.length ? `<h3>New</h3><ul class="mono">${diff.newFindings.map((f) => `<li>${esc(f.id)} (${esc(f.severity)}) ${esc(f.detail)}</li>`).join('')}</ul>` : ''}
       ${diff.resolved.length ? `<h3>Resolved</h3><ul class="mono">${diff.resolved.map((f) => `<li>${esc(f.id)} ${esc(f.detail)}</li>`).join('')}</ul>` : ''}</section>`
    : '';

  const hasRegister = gate && (gate.accepted.length || gate.expired.length);
  const acceptedHtml = hasRegister
    ? `<section id="register"><h2>Risk acceptance register</h2><div class="tw"><table class="grid"><thead><tr><th>Check</th><th>Reason</th><th>Owner / approver</th><th>Expires</th><th>State</th></tr></thead><tbody>${[...gate.accepted.map((a) => ({ ...a, state: 'Active' })), ...gate.expired.map((a) => ({ ...a, state: 'Expired' }))].map((a) => `<tr><td>${esc(a.check)} ${esc(a.title)}</td><td>${esc(a.reason)}</td><td>${esc(a.owner)}${a.approvedBy ? `<br>${esc(a.approvedBy)}` : ''}</td><td class="nowrap">${esc(a.expires)}</td><td>${esc(a.state)}</td></tr>`).join('')}</tbody></table></div></section>`
    : '';

  const all = CATEGORY_ORDER.filter((cat) => results.some((r) => r.category === cat))
    .map((cat) => `<tr class="catrow" id="cat-${slug(cat)}"><td colspan="6">${esc(cat)}</td></tr>${results.filter((r) => r.category === cat)
      .map((r) => `<tr><td class="mono nowrap">${['fail', 'warn', 'accepted'].includes(r.status) ? `<a href="#${esc(r.id)}">${esc(r.id)}</a>` : esc(r.id)}</td><td>${esc(r.title)}</td><td>${esc(TYPES[r.type]?.label || r.type)}</td><td>${esc(r.severity)}</td><td>${badge(r.status)}</td><td>${esc(tidy(r.message))}</td></tr>`).join('')}`).join('');

  const owaspFlagged = Object.keys(OWASP_MCP.items).filter((code) => owaspState(code, results).state === 'fail').length;
  const nav = [
    ['summary', 'Summary', ''],
    ['scope', local ? 'Inventory' : 'Scope and method', local ? String((meta.inventory || []).length) : ''],
    diff ? ['changes', 'Changes', String(diff.newFindings.length)] : null,
    !local && results.some((r) => AUTH_TESTS.includes(r.id)) ? ['auth', 'Auth tests', ''] : null,
    ['findings', 'Findings', String(issues.length), issues.some((r) => r.status === 'fail')],
    hasRegister ? ['register', 'Risk register', String(gate.accepted.length + gate.expired.length)] : null,
    ['owasp', 'OWASP Top 10', owaspFlagged ? `${owaspFlagged} flagged` : '', owaspFlagged > 0],
    ['untested', 'Not tested', ''],
    ['limits', 'Limitations', ''],
    ['all', 'All checks', String(results.length)],
  ].filter(Boolean);

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="${esc(meta.tool)}">
<title>${esc(score.grade)} · ${esc(title)} — ${esc(meta.reportId || '')}</title>
<style>${CSS}</style></head><body>
<input type="checkbox" id="theme-flip" class="vh" aria-label="Switch light or dark theme">
<div class="layout">
<nav class="rail" aria-label="Sections">
  <div class="brand">${esc(local ? 'Workstation check' : 'Readiness report')}</div><div class="rid">${esc(meta.reportId || '')}</div>
  ${nav.map(([id, label, n, hot]) => `<a href="#${id}">${esc(label)}${n ? `<span${hot ? ' class="hot"' : ''}>${esc(n)}</span>` : ''}</a>`).join('')}
  <label class="theme" for="theme-flip">◐ Light / dark</label>
</nav>
<main>
<section id="summary">
<div class="hero g-${tone}">
  ${ring(score)}
  <div>
    <div class="kicker">${esc(title)}</div>
    <h1 class="target">${target}</h1>
    ${score.verdict ? `<p class="verdict">${esc(score.verdict)}.</p>` : ''}
    <div class="pills-row">
      <span class="pill"><span class="s-fail">●</span> ${score.counts.fail} failed</span>
      <span class="pill"><span class="s-warn">●</span> ${score.counts.warn} to review</span>
      <span class="pill"><span class="s-pass">●</span> ${score.counts.pass} passed</span>
      ${score.counts.accepted ? `<span class="pill"><span class="s-accepted">●</span> ${score.counts.accepted} accepted</span>` : ''}
      ${score.capped ? `<span class="pill capped">Grade capped at ${esc(score.cappedBy)} by ${score.cappedBy === 'C' ? 'a high-severity vulnerability' : 'an open vulnerability'}</span>` : ''}
      ${report.signature ? `<span class="pill signed" title="${esc(describeSignature(report.signature))}">✓ Signed${report.signature.signer ? ` · ${esc(report.signature.signer)}` : ''}</span>` : ''}
    </div>
  </div>
  ${decision}
</div>
<div class="meta">
  ${preparedFor ? `<div><b>Prepared for</b> ${esc(preparedFor)}</div>` : ''}
  ${assessor ? `<div><b>Assessed by</b> ${esc(assessor)}</div>` : ''}
  <div><b>Date</b> ${esc(date(meta.finishedAt))}</div>
  <div><b>Scanner</b> ${esc(meta.tool)}</div>
  <div><b>Report ID</b> <span class="mono">${esc(meta.reportId || '—')}</span></div>
  ${report.signature ? `<div><b>Signature</b> ${esc(describeSignature(report.signature))}</div>` : ''}
</div>
${categoryStrip(results)}
${tiles}
${(() => {
  const top = issues.filter((r) => r.status === 'fail' || r.status === 'warn').slice(0, 3);
  if (!top.length) return '';
  return `<div class="topfix"><h3>Fix first</h3><ol>${top.map((r) => `<li><a href="#${esc(r.id)}" class="mono">${esc(r.id)}</a> <b>${esc(r.title)}</b> ${sevChip(r.severity)} ${typeChip(r.type)}<span class="sub">${esc(r.fix)}</span></li>`).join('')}</ol></div>`;
})()}
</section>

<section id="scope"><h2>${local ? 'Scope and inventory' : 'Scope and method'}</h2>
${scope}
</section>

${diffHtml}

${local ? '' : authSection(results)}

<section id="findings"><h2>Findings</h2>
${pills}
${findingsHtml}
</section>

${acceptedHtml}

<section id="owasp"><h2>OWASP MCP Top 10 coverage</h2>
<p class="sub">What this scan found for each OWASP MCP Top 10 ${esc(OWASP_MCP.version)} category. Mappings show which requirements each check gathers evidence for; passing a check does not by itself satisfy a requirement. Sources: ${link(OWASP_MCP.url, `OWASP MCP Top 10 ${OWASP_MCP.version}`)}; ${link(NSA_CSI.url, `NSA CSI “${NSA_CSI.title}”, ${NSA_CSI.id}`)}; ${link(NIST.url, `NIST ${NIST.version}`)}.</p>
${owaspGrid(results)}
</section>

${untestedSection(results, meta.profile)}

<section id="limits"><h2>Limitations</h2>
<ul>
  <li>This report records the automated tests listed below, run at the time shown. It is not a certification and does not prove the absence of vulnerabilities.</li>
  ${limits.map((l) => `<li>${esc(l)}</li>`).join('')}
  ${(notes || []).map((n) => `<li>${esc(n)}</li>`).join('')}
</ul>
</section>

<section id="all"><h2>All checks</h2>
<div class="tw"><table class="grid"><thead><tr><th>ID</th><th>Check</th><th>Type</th><th>Severity</th><th>Result</th><th>Detail</th></tr></thead><tbody>${all}</tbody></table></div>
</section>

<footer>Generated by ${esc(meta.tool)} on ${esc(date(meta.finishedAt))}. Report ID ${esc(meta.reportId || '—')}; SHA-256 of the report content: <span class="mono">${esc(meta.contentSha256 || '—')}</span>. Check that the matching JSON report is unaltered with <code>mcpready verify report.json</code>.${report.signature ? ` ${esc(describeSignature(report.signature))}; check who signed it with <code>mcpready verify report.json --public-key &lt;their key&gt;.pub</code>.` : ''} This page contains no scripts.</footer>
</main>
</div>
</body></html>
`;
}
