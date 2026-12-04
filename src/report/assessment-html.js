// Client assessment report: one self-contained HTML file, no external assets.
//
// Built for three readers at once:
//   - a decision-maker who reads page 1 only (overall risk, what could hurt
//     them, what to do first),
//   - the person who has to get things fixed (a remediation plan with
//     deadlines, owners and live progress tracking),
//   - the engineer who fixes them (technical evidence, folded away).
// On screen it is a live tracker: filter findings, set status and owner,
// copy a finding as a ticket, export progress for a retest. Progress is kept
// in the viewer's browser only. Printing (or Save as PDF) gives a clean
// paper report with every section expanded.

import { PRIORITIES, PRIORITY_INFO } from '../assess/review.js';
import { OWASP_MCP, NSA_CSI, NIST } from '../checks/frameworks.js';
import { describeSignature } from '../sign.js';
import { itemHtml, hiddenPayloads, reproHtml } from './html.js';

const luminance = (hex) => {
  const n = parseInt(hex.slice(1), 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255].map((c) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  }).reduce((sum, v, i) => sum + [0.2126, 0.7152, 0.0722][i] * v, 0);
};
const contrast = (a, b) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);

// Button text on the brand colour: whichever of white or dark ink reads better.
export function contrastInk(hex) {
  const l = luminance(hex);
  return contrast(l, 1) >= contrast(l, luminance('#15202b')) ? '#ffffff' : '#15202b';
}

const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const longDate = (iso) => (iso ? new Date(`${iso.slice(0, 10)}T12:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }) : '');
const lower1 = (s) => (s ? s[0].toLowerCase() + s.slice(1) : s);
// Scanner messages say "4 secret(s)"; a client report should say "4 secrets".
const tidy = (s) => String(s ?? '').replace(/\b(\d+)((?: [a-z-]+){1,6})\((e?s)\)/gi, (_, n, w, suf) => `${n}${w}${n === '1' ? '' : suf}`);
const ICON = { critical: '◆', high: '▲', medium: '●', low: '○', none: '✓' };
const STATUS = [['open', 'Open'], ['progress', 'In progress'], ['fixed', 'Fixed, awaiting retest'], ['wontfix', 'Will not fix']];

const DARK = '--ink:#e6ebf0;--muted:#a3b0bd;--line:#33404d;--bg:#11171d;--panel:#18212a;--accent:#8db7f0;--link:#8db7f0;--btn-ink:#11171d;--acc:#b9a4ff;--acc-bg:#241a40;--term:#0a0f14;--term-ink:#d7e1ea;'
  + '--crit:#ff8fb1;--crit-bg:#3a1422;--high:#ff9b8f;--high-bg:#3a1714;--med:#f5c26b;--med-bg:#33260f;--low:#9cc2ff;--low-bg:#14243d;--ok:#7ddc95;--ok-bg:#12301c';

function prio(p, { big = false } = {}) {
  const label = p === 'none' ? 'No real risk found' : PRIORITY_INFO[p].label;
  return `<span class="prio p-${p}${big ? ' big' : ''}"><span aria-hidden="true">${ICON[p]}</span> ${esc(label)}</span>`;
}

function list(items, cls = '') {
  return items.length ? `<ul${cls ? ` class="${cls}"` : ''}>${items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : '';
}

function frameworks(f) {
  const out = [];
  if (f.frameworks?.owasp?.length) out.push(`OWASP ${f.frameworks.owasp.map((o) => `${o} (${OWASP_MCP.items[o]})`).join(', ')}`);
  if (f.frameworks?.nist?.length) out.push(`NIST ${f.frameworks.nist.join(', ')}`);
  if (f.frameworks?.nsa?.length) out.push(`NSA CSI: ${f.frameworks.nsa.map((n) => `“${n}”`).join(', ')}`);
  return out.join(' · ');
}

// Fixes that are usually a config change or a one-line edit, with a typical effort.
const QUICK_WINS = {
  'MCP-C01': ['15 minutes', 'Move each secret into an environment variable and rotate it.'],
  'MCP-C02': ['30 minutes', 'Rotate the secret, then reference it from the environment instead of the file.'],
  'MCP-C03': ['5 minutes', 'Change http:// to https:// in the config.'],
  'MCP-C05': ['10 minutes', 'Upgrade the package to the fixed version, or remove it.'],
  'MCP-C06': ['10 minutes', 'Add an exact version to each launched package.'],
  'MCP-C07': ['2 minutes', 'Run chmod 600 on the config files that hold secrets.'],
  'MCP-C08': ['5 minutes', 'Turn off auto-approve so each tool call is confirmed.'],
  'MCP-K01': ['10 minutes', 'Delete the skill or strip the invisible characters.'],
  'MCP-K03': ['10 minutes', 'Strip the invisible characters from the rule file.'],
  'MCP-T02': ['10 minutes', 'Add a Strict-Transport-Security header at the proxy.'],
  'MCP-A06': ['10 minutes', 'Remove offline_access from the advertised scopes.'],
  'MCP-P02': ['5 minutes', 'Set the server name and version in its initialize response.'],
  'MCP-O01': ['10 minutes', 'Publish /.well-known/security.txt with a contact address.'],
  'MCP-R04': ['15 minutes', 'Add a SECURITY.md that says how to report a vulnerability.'],
  'MCP-R05': ['15 minutes', 'Delete the .env file from git, add it to .gitignore and rotate its secrets.'],
  'MCP-L09': ['20 minutes', 'Set additionalProperties: false on each tool input schema.'],
};

export function quickWins(a, n = 3) {
  return a.findings.filter((f) => QUICK_WINS[f.id]).slice(0, n).map((f) => ({ ref: f.ref, id: f.id, problem: f.problem, priority: f.priority, effort: QUICK_WINS[f.id][0], step: QUICK_WINS[f.id][1] }));
}

function summaryText(a) {
  const top = a.findings[0];
  const n = a.findings.length;
  if (!n) {
    return {
      headline: `No real risks were confirmed. ${plural(a.passed.length, 'check')} passed${a.ruledOut.length ? ` and ${plural(a.ruledOut.length, 'automated warning')} ${a.ruledOut.length === 1 ? 'was' : 'were'} reviewed and ruled out` : ''}.`,
      hurt: 'Nothing we tested is exposed today. The main residual risk is change: new AI tools, packages or skills added after this assessment.',
      bad: 'No confirmed issues. Read “What we did not test” before treating this as a clean bill of health.',
      first: ['Keep the current setup and re-assess after significant changes.'],
    };
  }
  const breakdown = PRIORITIES.filter((p) => a.counts[p]).map((p) => `${a.counts[p]} ${PRIORITY_INFO[p].label.toLowerCase()}`).join(', ');
  const urgent = a.findings.filter((f) => f.priority === top.priority);
  return {
    headline: `${PRIORITY_INFO[a.overall].label} risk. We confirmed ${plural(n, 'issue')} that ${n === 1 ? 'needs' : 'need'} fixing (${breakdown}). The most urgent: ${lower1(top.problem)}.`,
    hurt: top.impact || top.problem,
    bad: `${PRIORITY_INFO[a.overall].meaning} ${urgent.length > 1 ? `${urgent.length} issues are` : 'The top issue is'} rated ${PRIORITY_INFO[top.priority].label.toLowerCase()}: fix ${lower1(PRIORITY_INFO[top.priority].deadline)}.`,
    first: a.findings.slice(0, 3).map((f) => `${f.ref}: ${f.problem}`),
  };
}

function findingCard(f) {
  const payloads = hiddenPayloads(f);
  const callout = payloads.length
    ? `<div class="hidden-callout" role="note"><div class="hc-head">Hidden instruction found: invisible to people, read by the AI</div>${payloads.slice(0, 3).map((p) => `<div class="hc-text">${esc(p)}</div>`).join('')}</div>` : '';
  const changed = f.priorityReason
    ? `<p class="note"><b>Analyst rating.</b> The scanner suggested ${esc(PRIORITY_INFO[f.suggestedPriority].label)}; we rated it ${esc(PRIORITY_INFO[f.priority].label)} because ${esc(lower1(f.priorityReason.replace(/\.$/, '')))}.</p>` : '';
  const unreviewed = f.reviewed ? '' : '<p class="note warn"><b>Not yet reviewed by an analyst.</b> Shown as confirmed until someone decides.</p>';
  const items = f.details.length
    ? `<div class="items"><div class="lbl">Affected (${f.details.length})</div><ul class="f-items">${f.details.slice(0, 12).map(itemHtml).join('')}</ul>${f.details.length > 12 ? `<p class="sub">…and ${f.details.length - 12} more in the technical evidence.</p>` : ''}</div>` : '';
  const tech = [
    ['Check', `${esc(f.id)} · ${esc(f.title)}`],
    ['Scanner result', `${esc(f.scanStatus)} · ${esc(f.scannerSeverity)} severity · ${esc(f.typeLabel)}`],
    ['Scanner message', esc(tidy(f.message))],
    f.details.length > 12 ? ['All affected items', `<ul class="f-items">${f.details.map(itemHtml).join('')}</ul>`] : null,
    f.evidence.length ? ['Observed evidence', list(f.evidence, 'mono')] : null,
    f.reproduce.length ? ['Reproduce', reproHtml(f.reproduce)] : null,
    ['Confidence', `${esc(f.confidence)}${f.limits ? ` · ${esc(f.limits)}` : ''}`],
    frameworks(f) ? ['Standards', esc(frameworks(f))] : null,
    f.refUrl ? ['Reference', `<a href="${esc(f.refUrl)}">${esc(f.refUrl)}</a>`] : null,
  ].filter(Boolean);
  return `<article class="finding" id="${esc(f.ref)}" data-ref="${esc(f.ref)}" data-priority="${esc(f.priority)}">
  <header class="fhead">
    ${prio(f.priority)}
    <h3><span class="ref">${esc(f.ref)}</span> ${esc(f.problem)}</h3>
    <span class="due">${f.due ? `Fix by ${esc(longDate(f.due))}` : esc(f.deadline)}</span>
    ${f.retest ? `<span class="retest r-${esc(f.retest)}">${f.retest === 'new' ? 'New since last assessment' : 'Still open from last assessment'}</span>` : ''}
  </header>
  ${unreviewed}
  ${callout}
  <div class="cols">
    <div><div class="lbl">What we found</div><p>${esc(tidy(f.message))}${f.itemsRuledOut ? ` ${esc(`${f.itemsRuledOut} of these ${f.itemsRuledOut === 1 ? 'was' : 'were'} ruled out on review (section 3); ${f.details.length} remain${f.details.length === 1 ? 's' : ''}.`)}` : ''}</p>${items}</div>
    <div><div class="lbl">Why it matters</div><p>${esc(f.impact)}</p><div class="lbl">How to fix</div><p>${esc(f.fix)}</p></div>
  </div>
  ${changed}
  ${f.analystNote ? `<p class="note"><b>Analyst note.</b> ${esc(f.analystNote)}</p>` : ''}
  <details class="tech"><summary>Technical evidence for engineers</summary>
    <table class="kv">${tech.map(([k, v]) => `<tr><th scope="row">${k}</th><td>${v}</td></tr>`).join('')}</table>
  </details>
  <div class="tracker no-print" role="group" aria-label="Track ${esc(f.ref)}">
    <label>Status <select data-field="status">${STATUS.map(([v, l]) => `<option value="${v}">${l}</option>`).join('')}</select></label>
    <label>Owner <input data-field="owner" type="text" placeholder="Who will fix this" value="${esc(f.owner)}"></label>
    <label class="grow">Note <input data-field="note" type="text" placeholder="Ticket link or progress note"></label>
    <button type="button" class="btn ghost" data-copy="${esc(f.ref)}">Copy as ticket</button>
  </div>
</article>`;
}

export function renderAssessmentHtml(a) {
  const m = a.meta;
  const errors = a.issues.filter((i) => i.level === 'error');
  const draft = errors.length > 0;
  const s = summaryText(a);
  const headline = m.summary || s.headline;
  const firm = m.assessor.firm || 'Assessor not set';
  const client = m.client.name || 'Client not set';
  const title = `${client} · MCP Security Assessment`;
  const fix = a.findings;
  const local = m.kind === 'local';
  const inventory = m.scan.inventory || [];
  const tools = [...new Set(inventory.map((f) => f.client))];
  const servers = inventory.flatMap((f) => (f.servers || []).map((x) => x.name));

  const tickets = Object.fromEntries(fix.map((f) => [f.ref, {
    title: `[${PRIORITY_INFO[f.priority].label}] ${f.ref} ${f.problem}`,
    body: [`**Priority:** ${PRIORITY_INFO[f.priority].label}${f.due ? ` · fix by ${f.due}` : ` · ${f.deadline}`}`, '', `**What we found:** ${tidy(f.message)}`, ...f.details.slice(0, 20).map((d) => `- \`${d}\``), '', `**Why it matters:** ${f.impact}`, '', `**How to fix:** ${f.fix}`, '', `Check ${f.id} · ${m.assessmentId} (${m.assessor.firm || 'assessment'}, ${m.date})`].join('\n'),
  }]));
  const wins = quickWins(a);
  const due = (f) => (f.due ? `fix by ${longDate(f.due)}` : lower1(f.deadline));
  const execText = [
    `${title}`,
    `${firm} · ${longDate(m.date)} · ${m.assessmentId}`,
    '',
    `Overall risk: ${PRIORITY_INFO[a.overall]?.label || 'None'}`,
    headline,
    '',
    `Confirmed issues: ${fix.length}${fix.length ? ` (${PRIORITIES.filter((p) => a.counts[p]).map((p) => `${a.counts[p]} ${PRIORITY_INFO[p].label.toLowerCase()}`).join(', ')})` : ''}`,
    ...(fix.length ? ['', 'Top actions:', ...fix.slice(0, 3).map((f, i) => `${i + 1}. [${PRIORITY_INFO[f.priority].label}] ${f.problem}: ${f.fix} (${due(f)})`)] : []),
    ...(wins.length ? ['', 'Quick wins:', ...wins.map((w) => `- ${w.problem}: ${w.step} (about ${w.effort})`)] : []),
  ].join('\n');
  const json = JSON.stringify({ id: m.assessmentId, refs: fix.map((f) => f.ref), tickets, exec: execText }).replace(/</g, '\\u003c');
  const brand = m.assessor.accentColor || null;
  const logo = m.assessor.logo ? `<img class="logo" src="${esc(m.assessor.logo)}" alt="${esc(firm)} logo">` : '';
  const winsHtml = wins.length ? `<div class="wins" aria-labelledby="h-wins"><h3 id="h-wins">Top ${wins.length === 1 ? 'quick win' : `${wins.length} quick wins`}</h3><p class="sub">Small changes that close a confirmed risk today.</p><ol>${wins.map((w) => `<li><a href="#${esc(w.ref)}" class="mono">${esc(w.ref)}</a> <b>${esc(w.problem)}</b> ${prio(w.priority)}<div>${esc(w.step)} <span class="effort">≈ ${esc(w.effort)}</span></div></li>`).join('')}</ol></div>` : '';
  const toc = [
    ['h-exec', '1. Executive summary'],
    a.comparison ? ['h-changes', 'Changes since last time'] : null,
    ['h-find', `2. Findings${fix.length ? ` (${fix.length})` : ''}`],
    ['h-ruled', '3. Ruled out'],
    a.accepted.length ? ['h-acc', 'Accepted risks'] : null,
    ['h-plan', '4. Remediation plan'],
    ['h-how', '5. How we tested'],
    ['h-std', 'A. Standards and limits'],
    ['h-int', 'B. Report integrity'],
  ].filter(Boolean);
  const tocHtml = `<nav class="toc no-print" aria-label="Contents"><div class="lbl">Contents</div><ol>${toc.map(([id, t]) => `<li><a href="#${id}">${esc(t)}</a></li>`).join('')}</ol></nav>`;

  const comparison = a.comparison ? `<section aria-labelledby="h-changes"><h2 id="h-changes">Changes since the last assessment</h2>
<p>Compared with ${esc(a.comparison.assessmentId || 'the previous assessment')}${a.comparison.date ? ` of ${esc(longDate(a.comparison.date))}` : ''}: <b>${plural(a.comparison.fixed.length, 'issue')} fixed</b>, ${a.comparison.stillOpen.length} still open, ${a.comparison.new.length} new.</p>
${a.comparison.fixed.length ? `<div class="lbl">Fixed and confirmed by retest</div>${list(a.comparison.fixed.map((f) => `${f.problem} (previously ${f.ref})`))}` : ''}</section>` : '';

  const ruled = a.ruledOut.length ? `<div class="tw"><table class="grid"><thead><tr><th scope="col">Flagged by the scanner</th><th scope="col">Why it is not a risk</th></tr></thead><tbody>${a.ruledOut.map((r) => `<tr><td><b>${esc(r.problem)}</b> <span class="sub mono">${esc(r.id)}</span>${r.partial ? '<div class="sub">Some items only; the rest are in the findings above.</div>' : ''}${r.items.length ? list(r.items.flatMap((i) => i.lines), 'mono small') : ''}</td><td>${esc(r.reason)}</td></tr>`).join('')}</tbody></table></div>`
    : '<p>The scanner raised no warnings that turned out to be false alarms.</p>';

  const acceptedHtml = a.accepted.length ? `<section aria-labelledby="h-acc"><h2 id="h-acc">Accepted risks</h2><p class="sub">Real issues the business has chosen to live with for now, with an owner and an end date.</p>
<div class="tw"><table class="grid"><thead><tr><th scope="col">Risk</th><th scope="col">Why it is accepted</th><th scope="col">Owner</th><th scope="col">Review by</th></tr></thead><tbody>${a.accepted.map((r) => `<tr><td><b>${esc(r.problem)}</b> <span class="sub mono">${esc(r.id)}</span></td><td>${esc(r.reason)}</td><td>${esc(r.owner)}</td><td class="nowrap">${esc(longDate(r.expires))}</td></tr>`).join('')}</tbody></table></div></section>` : '';

  const plan = fix.length ? `<div class="tw"><table class="grid plan"><thead><tr><th scope="col">Ref</th><th scope="col">Priority</th><th scope="col">Action</th><th scope="col">Fix by</th><th scope="col">Owner</th><th scope="col">Status</th></tr></thead><tbody>${fix.map((f) => `<tr data-ref="${esc(f.ref)}"><td class="mono nowrap"><a href="#${esc(f.ref)}">${esc(f.ref)}</a></td><td>${prio(f.priority)}</td><td><b>${esc(f.problem)}</b><div class="sub">${esc(f.fix)}</div></td><td class="nowrap">${f.due ? esc(longDate(f.due)) : esc(f.deadline)}</td><td data-show="owner">${esc(f.owner)}</td><td data-show="status">Open</td></tr>`).join('')}</tbody></table></div>` : '<p>Nothing to fix.</p>';

  const scope = [
    ['Client', esc(client)],
    ['System', esc(m.target)],
    local && tools.length ? ['AI tools found', esc(tools.join(', '))] : null,
    local && servers.length ? ['MCP servers', esc(servers.join(', '))] : null,
    local && m.scan.skills ? ['Agent skills', `${esc(m.scan.skills)} reviewed`] : null,
    local && m.scan.ruleFiles ? ['AI rule files', `${esc(m.scan.ruleFiles)} reviewed`] : null,
    !local && m.scan.serverInfo?.name ? ['Server', esc(`${m.scan.serverInfo.name} ${m.scan.serverInfo.version || ''}`)] : null,
    !local && m.scan.profile ? ['Deployment profile', `${esc(m.scan.profile.title)}: ${esc(m.scan.profile.description)}`] : null,
    ['Test type', local
      ? (m.scan.connected ? 'Configuration review on this computer; configured servers were contacted to list their tools.' : 'Configuration review on this computer. Nothing was sent off the machine.')
      : (m.scan.active ? 'Remote testing with the owner\'s written permission, including active tests (invalid tokens, untrusted origins, malformed input).' : 'Remote passive testing: only the requests any normal MCP client makes.')],
    ['Test window', esc(m.scan.startedAt ? new Date(m.scan.startedAt).toUTCString() : longDate(m.date))],
    ['Assessor', esc([m.assessor.analyst, m.assessor.firm].filter(Boolean).join(', '))],
  ].filter(Boolean);

  const owasp = `<div class="owgrid">${a.owasp.map((o) => {
    const st = o.confirmed.length ? 'fail' : o.checked ? 'pass' : 'manual';
    const lbl = o.confirmed.length ? `${plural(o.confirmed.length, 'confirmed risk')}` : o.checked ? `No confirmed risks (${plural(o.checked, 'check')})` : 'Not assessed';
    return `<div class="ow o-${st}"><div class="oc">${esc(o.code)}</div><div class="on">${esc(o.name)}</div><div class="ol">${esc(lbl)}</div>${o.confirmed.length ? `<div class="oids">${o.confirmed.map((r) => `<a href="#${esc(r)}">${esc(r)}</a>`).join(' ')}</div>` : (o.gap ? `<div class="sub">${esc(o.gap)}</div>` : '')}</div>`;
  }).join('')}</div><div class="legend"><span><i class="o-fail"></i>Confirmed risk</span><span><i class="o-pass"></i>Checked, no risk confirmed</span><span><i class="o-manual"></i>Not assessed automatically</span></div>`;

  const notTested = [
    ...a.notTested.map((n) => `<li><b>${esc(n.checks.map((c) => c.title).join('; '))}</b>: ${esc(n.reason)}</li>`),
    `<li><b>Behaviour inside the tools</b>: business logic, per-record permissions and data handling need code review or manual testing.</li>`,
    m.kind === 'local' ? '<li><b>The servers themselves</b>: this review covers how AI tools are configured on the computer, not the security of the remote services they connect to.</li>' : '',
  ].join('');

  const issueList = a.issues.length ? `<div class="draft no-print-if-final" role="alert"><b>${draft ? 'Draft: not ready to send.' : 'Review warnings.'}</b> ${draft ? 'Fix these in the review file, then generate the report again:' : ''}${list(a.issues.map((i) => `${i.level === 'error' ? 'Must fix' : 'Check'}: ${i.message}`))}</div>` : '';

  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="${esc(m.tool)}">
<title>${esc(draft ? `DRAFT · ${title}` : title)}</title>
<style>
:root{--ink:#15202b;--muted:#566472;--line:#d9dfe5;--bg:#fff;--panel:#f5f7f9;--accent:#1f4e8c;--link:#175cd3;--btn-ink:#fff;--acc:#6941c6;--acc-bg:#f4f1fe;--term:#0f1720;--term-ink:#d7e1ea;
--crit:#8a1538;--crit-bg:#fdf0f4;--high:#b42318;--high-bg:#fef3f2;--med:#9a5b00;--med-bg:#fff7e8;--low:#175cd3;--low-bg:#eff5ff;--ok:#1a7f37;--ok-bg:#edfbf1}
${brand ? `:root{--accent:${brand};--link:${brand};--brand:${brand}}:root{--btn-ink:${contrastInk(brand)}}` : ':root{--brand:var(--accent)}'}
@media screen and (prefers-color-scheme:dark){:root:not([data-theme=light]){${DARK}}}
:root[data-theme=dark]{${DARK}}
@media screen and (prefers-color-scheme:dark){:root:not([data-theme=light]) .logo{background:#fff;padding:6px 8px;border-radius:8px}}:root[data-theme=dark] .logo{background:#fff;padding:6px 8px;border-radius:8px}
*{box-sizing:border-box}html{scroll-padding-top:70px}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--link)}.skip{position:absolute;left:-999px}.skip:focus{left:16px;top:8px;background:var(--bg);padding:6px 10px;z-index:9}
.bar{position:sticky;top:0;z-index:5;background:var(--bg);border-bottom:1px solid var(--line)}
.bar .in{max-width:1000px;margin:0 auto;padding:10px 20px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.bar .who{font-weight:700;margin-right:auto;display:flex;gap:8px;align-items:center}.bar .who span{font-weight:400;color:var(--muted)}
.btn{font:inherit;font-size:13px;padding:6px 12px;border-radius:6px;border:1px solid var(--accent);background:var(--accent);color:var(--btn-ink);cursor:pointer}
.btn.ghost{background:transparent;color:var(--accent)}.btn:focus-visible,select:focus-visible,input:focus-visible,summary:focus-visible{outline:3px solid var(--link);outline-offset:2px}
main{max-width:1000px;margin:0 auto;padding:24px 20px 60px}
h1{font-size:30px;line-height:1.2;margin:6px 0}h2{font-size:21px;margin:44px 0 12px;padding-bottom:6px;border-bottom:2px solid var(--line)}h3{font-size:16px;margin:0}
.sub{color:var(--muted);font-size:13px}.small{font-size:12px}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;word-break:break-word}.nowrap{white-space:nowrap}
.lbl{font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin:10px 0 2px}
.cover{border:1px solid var(--line);border-radius:12px;padding:28px;background:var(--panel)}
.cover{border-top:5px solid var(--brand)}.cover .firm{color:var(--accent);font-weight:700;letter-spacing:.02em}
.cover .head{display:flex;justify-content:space-between;gap:16px;align-items:flex-start}.logo{max-height:56px;max-width:200px;object-fit:contain}
.wins{border:1.5px solid var(--ok);background:var(--ok-bg);border-radius:12px;padding:12px 16px;margin:16px 0}.wins h3{color:var(--ok);font-size:15px}.wins ol{margin:6px 0 0;padding-left:20px}.wins li{margin:6px 0}.effort{font-size:12px;font-weight:700;color:var(--ok);white-space:nowrap}
.toc{border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin:18px 0}.toc ol{list-style:none;margin:4px 0 0;padding:0;columns:2;gap:20px}.toc li{margin:3px 0;font-size:14px}.toc a{text-decoration:none;color:var(--ink);display:block;padding:1px 8px;border-left:2px solid transparent}.toc a:hover{color:var(--link)}.toc a.on{border-left-color:var(--accent);color:var(--accent);font-weight:600}
@media screen and (min-width:1400px){.toc{position:fixed;top:72px;left:calc(50% - 500px - 240px);width:220px;margin:0;border:none;padding:0}.toc ol{columns:1}}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px 24px;margin-top:20px}.meta div{font-size:13px;color:var(--muted)}.meta b{display:block;color:var(--ink);font-size:15px}
.prio{display:inline-flex;gap:5px;align-items:center;font-size:12px;font-weight:700;padding:2px 9px;border-radius:999px;border:1.5px solid currentColor;white-space:nowrap}
.prio.big{font-size:16px;padding:4px 14px}
.p-critical{color:var(--crit);background:var(--crit-bg)}.p-high{color:var(--high);background:var(--high-bg)}.p-medium{color:var(--med);background:var(--med-bg)}.p-low{color:var(--low);background:var(--low-bg)}.p-none{color:var(--ok);background:var(--ok-bg)}
.headline{font-size:19px;line-height:1.45;margin:18px 0}
.qa{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}.qa div{border:1px solid var(--line);border-radius:10px;padding:12px 14px}.qa h3{font-size:14px;color:var(--accent);margin-bottom:4px}.qa p,.qa ol{margin:0}.qa ol{padding-left:18px}
.counts{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:16px 0}.count{border:1px solid var(--line);border-radius:10px;padding:10px 12px}.count .n{font-size:28px;font-weight:800;line-height:1.1}
.progress{margin:14px 0;border:1px solid var(--line);border-radius:10px;padding:10px 14px}.meter{height:10px;border-radius:6px;background:var(--panel);overflow:hidden;border:1px solid var(--line)}.meter i{display:block;height:100%;width:0;background:var(--ok)}
.good{columns:2;gap:24px;padding-left:18px}.good li::marker{content:"✓  ";color:var(--ok)}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0 4px}.chip{font:inherit;font-size:13px;padding:4px 11px;border-radius:999px;border:1px solid var(--line);background:var(--bg);color:var(--ink);cursor:pointer}.chip[aria-pressed=true]{border-color:var(--accent);background:var(--accent);color:var(--bg)}
.filters input{font:inherit;font-size:13px;padding:5px 10px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);min-width:200px}
.finding{border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:14px 0;break-inside:avoid-page}
.finding[data-priority=critical]{border-left:6px solid var(--crit)}.finding[data-priority=high]{border-left:6px solid var(--high)}.finding[data-priority=medium]{border-left:6px solid var(--med)}.finding[data-priority=low]{border-left:6px solid var(--low)}
.finding.done{opacity:.72}.finding.done h3{text-decoration:line-through}
.fhead{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.fhead h3{flex:1 1 300px}.ref{font-family:ui-monospace,Menlo,monospace;color:var(--muted);font-weight:600}.due{font-size:13px;color:var(--muted);font-weight:600}
.retest{font-size:12px;padding:1px 8px;border-radius:6px;background:var(--panel);border:1px solid var(--line)}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:18px}.cols p{margin:2px 0 6px}
.note{background:var(--panel);border-radius:8px;padding:8px 12px;font-size:14px;margin:8px 0}.note.warn{background:var(--med-bg);color:var(--ink)}
ul{margin:4px 0;padding-left:20px}li{margin:2px 0}
details.tech{margin-top:10px;border-top:1px dashed var(--line);padding-top:8px}details.tech summary{cursor:pointer;font-weight:600;color:var(--accent);font-size:14px}
pre{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:10px;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all;margin:4px 0}
.f-items{list-style:none;margin:0;padding:0}.f-items li{padding:5px 0;border-top:1px dashed var(--line);font-size:13.5px}.f-items li:first-child{border-top:none}
.subj{font:12.5px ui-monospace,Menlo,monospace;background:var(--panel);border:1px solid var(--line);border-radius:5px;padding:0 5px;word-break:break-all}.field{font-size:11.5px;font-weight:600;color:var(--acc);background:var(--acc-bg);border-radius:5px;padding:1px 6px}
q.ex{display:block;margin:3px 0 0 2px;padding:3px 9px;border-left:3px solid var(--med);background:var(--med-bg);font:12.5px/1.45 ui-monospace,Menlo,monospace;quotes:none;word-break:break-word}.hidtag{font-size:11px;font-weight:700;color:var(--high)}
.hidden-callout{margin:10px 0;border:1.5px solid var(--high);border-radius:10px;background:var(--high-bg);overflow:hidden}.hc-head{font-size:12px;font-weight:800;letter-spacing:.03em;text-transform:uppercase;color:var(--high);padding:7px 12px;border-bottom:1px solid var(--high)}.hc-text{font:600 14px/1.5 ui-monospace,Menlo,monospace;padding:9px 12px;color:var(--ink);word-break:break-word}.hc-text::before{content:"⚠ ";font-family:system-ui}
.term{border-radius:10px;overflow:hidden;border:1px solid #1f2b36;margin:4px 0}.termbar{display:flex;align-items:center;gap:6px;background:#1b2631;color:#9fb0c0;padding:6px 10px;font-size:11px}.termbar span{width:9px;height:9px;border-radius:50%;background:#3b4b5a}.termbar b{margin-left:6px;letter-spacing:.06em}.termbar i{margin-left:auto;font-style:normal;opacity:.8}
pre.repro{margin:0;border:none;border-radius:0;background:var(--term);color:var(--term-ink);padding:12px 14px;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-all}mark{background:#f5c04a33;color:#ffd479;border-radius:3px;padding:0 2px}
.owgrid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px;margin:10px 0}.ow{border-radius:10px;padding:10px 11px;border:1px solid var(--line);background:var(--bg);font-size:12.5px;display:flex;flex-direction:column;gap:3px;break-inside:avoid}.oc{font-weight:800;font-size:13px}.on{font-weight:600;line-height:1.3}.ol{font-weight:700;font-size:12px}.oids a{font:11.5px ui-monospace,Menlo,monospace;margin-right:4px}
.o-fail{border-color:var(--high);background:var(--high-bg)}.o-fail .ol{color:var(--high)}.o-pass{border-color:var(--ok);background:var(--ok-bg)}.o-pass .ol{color:var(--ok)}.o-manual{background:repeating-linear-gradient(45deg,var(--panel),var(--panel) 6px,var(--bg) 6px,var(--bg) 12px)}.o-manual .ol{color:var(--muted)}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--muted);margin-bottom:12px}.legend i{display:inline-block;width:11px;height:11px;border-radius:3px;margin-right:5px;vertical-align:-1px;border:1px solid var(--line)}
.tracker{display:flex;gap:10px;flex-wrap:wrap;align-items:end;margin-top:12px;padding-top:10px;border-top:1px solid var(--line)}
.tracker label{display:flex;flex-direction:column;font-size:11.5px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;gap:3px}.tracker .grow{flex:1 1 200px}
.tracker select,.tracker input{font:inherit;font-size:14px;text-transform:none;letter-spacing:0;font-weight:400;padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink)}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{text-align:left;vertical-align:top;padding:8px 10px;border-top:1px solid var(--line)}
.grid thead th{background:var(--panel);font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}.kv th{width:190px;color:var(--muted);font-weight:600;font-size:13px}
.gap{color:var(--med);font-weight:700}
.tw{overflow-x:auto;-webkit-overflow-scrolling:touch}td,th{overflow-wrap:anywhere}
.steps{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;counter-reset:s}.steps>div{border:1px solid var(--line);border-radius:10px;padding:12px}.steps>div::before{counter-increment:s;content:counter(s);display:inline-grid;place-items:center;width:24px;height:24px;border-radius:50%;background:var(--accent);color:var(--bg);font-weight:700;font-size:13px;margin-bottom:6px}.steps b{display:block}.steps .n{color:var(--accent);font-weight:700;margin-top:4px}
.draft{border:2px solid var(--high);background:var(--high-bg);border-radius:10px;padding:12px 16px;margin:0 0 18px}
.watermark{display:none}
footer{margin-top:48px;border-top:1px solid var(--line);padding-top:12px;font-size:12px;color:var(--muted)}
.toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:var(--ink);color:var(--bg);padding:8px 14px;border-radius:8px;font-size:14px;opacity:0;transition:opacity .2s;pointer-events:none}.toast.show{opacity:1}
@media (max-width:720px){.toc ol{columns:1}.cover .head{flex-direction:column-reverse}.qa,.cols,.steps{grid-template-columns:1fr}.counts,.owgrid{grid-template-columns:repeat(2,1fr)}.good{columns:1}h1{font-size:24px}.kv th{width:auto}.kv tr{display:block;border-top:1px solid var(--line);padding:6px 0}.kv th,.kv td{display:block;border:none;padding:2px 0}.plan{min-width:560px}.bar .who{flex-basis:100%}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
@media print{
  :root{--ink:#000;--muted:#444;--line:#bbb;--bg:#fff;--panel:#f3f3f3}
  @page{margin:16mm 14mm 18mm}
  body{font-size:11pt}.bar,.no-print,.filters,.tracker,.progress,.skip,.toast{display:none!important}
  main{padding:0;max-width:none}a{color:inherit;text-decoration:none}
  .cover{border:none;background:none;padding:0;min-height:60vh}.page{break-before:page}
  h2{break-after:avoid}.qa div,.count,tr,.cols>div,.note,.kv tr{break-inside:avoid}
  .finding{display:block!important;break-inside:auto;border-left-width:4px}.fhead{break-after:avoid}
  details.tech>summary{list-style:none;font-size:10pt;color:var(--muted)}
  details.tech::details-content{content-visibility:visible;display:block}
  pre.repro{background:#f3f3f3;color:#000}mark{background:#ffe9a8;color:#000}.term{border-color:#ccc}.termbar{background:#e8e8e8;color:#333}
  ${draft ? '.watermark{display:block;position:fixed;top:40%;left:0;right:0;text-align:center;font-size:90pt;font-weight:800;color:rgba(180,35,24,.12);transform:rotate(-24deg);z-index:-1}' : '.draft{display:none}'}
}
</style>
<script>try{const t=localStorage.getItem('mcpready:theme');if(t==='light'||t==='dark')document.documentElement.dataset.theme=t;}catch(e){}</script>
</head>
<body>
<a class="skip" href="#content">Skip to the report</a>
<div class="watermark" aria-hidden="true">DRAFT</div>
<div class="bar"><div class="in">
  <div class="who">${esc(firm)} <span class="nowrap">· ${esc(m.assessmentId)}</span></div>
  <button class="btn ghost" type="button" id="copy-exec" title="Overall risk, top actions and deadlines, as plain text for an email or Slack">Copy executive summary</button>
  <button class="btn ghost" type="button" id="export">Export progress</button>
  <label class="btn ghost" for="import" style="margin:0">Import progress</label><input id="import" type="file" accept="application/json" hidden>
  <button class="btn ghost" type="button" id="theme" aria-label="Switch between light and dark">◐</button>
  <button class="btn" type="button" id="print">Print or save PDF</button>
</div></div>
<main id="content">
${issueList}
<section class="cover" aria-label="Report cover">
  <div class="head"><div><div class="firm">${esc(firm)}</div>
  <div class="sub">AI &amp; MCP security assessment</div></div>${logo}</div>
  <h1>Security Assessment Report</h1>
  <div>Prepared for <b>${esc(client)}</b> · ${esc(m.target)}</div>
  <div class="meta">
    <div><b>${prio(a.overall, { big: true })}</b>Overall risk</div>
    <div><b>${esc(longDate(m.date))}</b>Assessment date</div>
    <div><b class="mono">${esc(m.assessmentId)}</b>Report ID</div>
    <div><b>${esc(m.classification)}</b>Classification</div>
    ${a.signature ? `<div><b><span class="prio p-none">✓ Signed</span></b>${esc(a.signature.signer || a.signature.keyId)}</div>` : ''}
  </div>
  <p class="sub" style="margin-top:18px">${esc(m.classification)}: prepared for ${esc(client)} only.${m.assessor.email || m.assessor.website ? ` Questions: ${esc([m.assessor.email, m.assessor.website].filter(Boolean).join(' · '))}` : ''}</p>
</section>
${tocHtml}

<section class="page" aria-labelledby="h-exec"><h2 id="h-exec">1. Executive summary</h2>
<p class="headline">${prio(a.overall)} ${esc(headline)}</p>
<div class="qa">
  <div><h3>What could hurt you</h3><p>${esc(s.hurt)}</p></div>
  <div><h3>How serious it is</h3><p>${esc(s.bad)}</p></div>
  <div><h3>What to do first</h3><ol>${s.first.map((x) => `<li>${esc(x)}</li>`).join('')}</ol></div>
</div>
${winsHtml}
<div class="counts" role="list">${PRIORITIES.map((p) => `<div class="count" role="listitem"><div class="n">${a.counts[p]}</div>${prio(p)}<div class="sub">${esc(PRIORITY_INFO[p].deadline)}</div></div>`).join('')}</div>
${fix.length ? `<div class="progress no-print" aria-live="polite"><div class="lbl">Remediation progress (tracked in this browser)</div><div class="meter"><i id="meter"></i></div><div class="sub" id="progress-text">0 of ${fix.length} fixed</div></div>` : ''}
<p>We tested ${plural(m.testsRun, 'security check')} and a person reviewed all ${plural(m.flagsReviewed, 'flag')} the scanner raised: ${plural(fix.length, 'real risk')} confirmed, ${plural(a.ruledOut.filter((r) => !r.partial).length, 'false alarm')} ruled out${a.ruledOut.some((r) => r.partial) ? ` (plus ${plural(a.ruledOut.filter((r) => r.partial).reduce((n, r) => n + r.items.reduce((k, i) => k + i.lines.length, 0), 0), 'flagged item')} within confirmed findings)` : ''}${a.accepted.length ? `, ${plural(a.accepted.length, 'risk')} accepted` : ''}.</p>
${a.passed.length ? `<div class="lbl">What is working well</div><ul class="good">${a.passed.map((p) => `<li>${esc(p.good)}</li>`).join('')}</ul>` : ''}
</section>
${comparison}

<section class="page" aria-labelledby="h-find"><h2 id="h-find">2. Findings</h2>
<p class="sub">Most urgent first. Each finding says what we found, why it matters and how to fix it; technical evidence for engineers is folded under each one.</p>
${fix.length ? `<div class="filters no-print" role="toolbar" aria-label="Filter findings">
  <button class="chip" type="button" data-filter="all" aria-pressed="true">All (${fix.length})</button>
  ${PRIORITIES.filter((p) => a.counts[p]).map((p) => `<button class="chip" type="button" data-filter="${p}" aria-pressed="false">${PRIORITY_INFO[p].label} (${a.counts[p]})</button>`).join('')}
  <button class="chip" type="button" data-filter="todo" aria-pressed="false">Not fixed yet</button>
  <input type="search" id="q" placeholder="Search findings" aria-label="Search findings">
</div><p class="sub no-print" id="shown" aria-live="polite"></p>` : ''}
${fix.length ? fix.map(findingCard).join('\n') : '<p>No real risks were confirmed.</p>'}
</section>

<section aria-labelledby="h-ruled"><h2 id="h-ruled">3. Reviewed and ruled out</h2>
<p class="sub">The scanner flagged these, but on review they are not real risks. They are listed so you can see that every flag was checked, and why.</p>
${ruled}
</section>
${acceptedHtml}

<section class="page" aria-labelledby="h-plan"><h2 id="h-plan">4. Remediation plan</h2>
<p class="sub">A checklist for your team. Assign an owner to each item; we can re-test once they are fixed. On screen, status and owner come from the tracker under each finding.</p>
${plan}
</section>

<section aria-labelledby="h-how"><h2 id="h-how">5. How we tested</h2>
<div class="steps">
  <div><b>Scan</b>Automated tests against the MCP specification, NSA guidance and the OWASP MCP Top 10.<div class="n">${plural(m.testsRun, 'test')} run</div></div>
  <div><b>Check</b>An analyst reviews every warning and failure and removes false alarms.<div class="n">${plural(m.flagsReviewed, 'flag')} reviewed</div></div>
  <div><b>Rate</b>Confirmed problems are rated by business impact and urgency.<div class="n">${plural(fix.length, 'real risk')}</div></div>
  <div><b>Report</b>Plain-language findings, fixes and a remediation plan.<div class="n">This document</div></div>
</div>
<table class="kv" style="margin-top:14px">${scope.map(([k, v]) => `<tr><th scope="row">${k}</th><td>${v}</td></tr>`).join('')}</table>
<div class="lbl">How to read the ratings</div>
<div class="tw"><table class="grid"><thead><tr><th scope="col">Priority</th><th scope="col">Meaning</th><th scope="col">Fix within</th></tr></thead><tbody>${PRIORITIES.map((p) => `<tr><td>${prio(p)}</td><td>${esc(PRIORITY_INFO[p].meaning)}</td><td class="nowrap">${esc(PRIORITY_INFO[p].deadline)}</td></tr>`).join('')}</tbody></table></div>
</section>

<section class="page" aria-labelledby="h-std"><h2 id="h-std">Appendix A. Standards coverage and limits</h2>
<p class="sub">Coverage shows where this assessment gathered evidence. Passing a check does not by itself satisfy a requirement. Sources: <a href="${esc(OWASP_MCP.url)}">OWASP MCP Top 10 ${esc(OWASP_MCP.version)}</a>; <a href="${esc(NSA_CSI.url)}">NSA CSI ${esc(NSA_CSI.id)}</a>; <a href="${esc(NIST.url)}">NIST ${esc(NIST.version)}</a>.</p>
${owasp}
<div class="lbl">What we did not test</div><ul>${notTested}</ul>
<div class="lbl">Limitations</div>
<p>This assessment describes the tests run at the time shown and the configuration in place then. It is not a certification and does not prove that no other vulnerabilities exist. ${m.scan.active ? '' : 'No attack-style (active) tests were performed. '}Automated tools cannot judge business logic. We recommend re-testing after significant changes.</p>
</section>

<section aria-labelledby="h-int"><h2 id="h-int">Appendix B. Report integrity</h2>
<table class="kv">
  <tr><th scope="row">Assessment ID</th><td class="mono">${esc(m.assessmentId)}</td></tr>
  <tr><th scope="row">Assessment SHA-256</th><td class="mono">${esc(m.sha256)}</td></tr>
  <tr><th scope="row">Scan report</th><td class="mono">${esc(m.scan.reportId)} · ${esc(m.scan.tool)}</td></tr>
  <tr><th scope="row">Scan SHA-256</th><td class="mono">${esc(m.scan.sha256)} ${m.scan.verified ? '<span class="p-none prio">✓ verified</span>' : '<span class="p-high prio">✗ does not match</span>'}</td></tr>
  <tr><th scope="row">Digital signature</th><td>${a.signature ? `${esc(describeSignature(a.signature))}. Confirm it with <code>mcpready verify assessment.json --public-key &lt;assessor's key&gt;.pub</code>, using the public key the assessor gave you separately.` : 'Not signed. The fingerprint above still shows whether the file was changed.'}</td></tr>
  ${m.scan.score ? `<tr><th scope="row">Automated score</th><td>${esc(m.scan.score.grade)} (${esc(m.scan.score.value)}/100) before analyst review</td></tr>` : ''}
</table>
<p class="sub">The assessment file (assessment.json) contains the full scan and every analyst decision. Anyone can confirm neither was changed with <code>npx @mkaneria6/mcp-readiness verify assessment.json</code>.</p>
<div class="lbl">Glossary</div>
<table class="kv">
  <tr><th scope="row">MCP</th><td>Model Context Protocol: the standard way AI assistants connect to outside tools and data.</td></tr>
  <tr><th scope="row">MCP server</th><td>A program that gives an AI assistant tools, such as reading email or querying a database.</td></tr>
  <tr><th scope="row">Agent skill</th><td>A set of written instructions an AI assistant follows for a task. Skills can contain commands.</td></tr>
  <tr><th scope="row">Token / API key</th><td>A secret that works like a password for software. Whoever holds it can act as you.</td></tr>
  <tr><th scope="row">Pinning</th><td>Fixing a package to an exact, reviewed version so updates cannot change what runs without a review.</td></tr>
  <tr><th scope="row">False alarm</th><td>Something an automated check flagged that a person confirmed is not a real risk.</td></tr>
</table>
</section>

<footer>${esc(firm)}${m.assessor.website ? ` · ${esc(m.assessor.website)}` : ''}${m.assessor.email ? ` · ${esc(m.assessor.email)}` : ''} · ${esc(m.classification)} · Generated with ${esc(m.tool)} (Apache-2.0).</footer>
</main>
<div class="toast" id="toast" role="status"></div>
<script type="application/json" id="data">${json}</script>
<script>
(() => {
  const D = JSON.parse(document.getElementById('data').textContent);
  const KEY = 'mcpready:' + D.id;
  const LABEL = ${JSON.stringify(Object.fromEntries(STATUS))};
  let state = {};
  try { state = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; } catch (e) { state = {}; }
  const save = () => { try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) {} };
  const toast = (t) => { const el = document.getElementById('toast'); el.textContent = t; el.classList.add('show'); setTimeout(() => el.classList.remove('show'), 1800); };
  const cards = [...document.querySelectorAll('.finding')];

  function paint() {
    let fixed = 0;
    for (const card of cards) {
      const ref = card.dataset.ref; const s = state[ref] || {};
      for (const el of card.querySelectorAll('[data-field]')) { const v = s[el.dataset.field]; if (v !== undefined && el.value !== v) el.value = v; }
      const st = s.status || 'open';
      card.classList.toggle('done', st === 'fixed');
      if (st === 'fixed') fixed++;
      const row = document.querySelector('tr[data-ref="' + ref + '"]');
      if (row) {
        row.querySelector('[data-show=status]').textContent = LABEL[st] || 'Open';
        const owner = s.owner !== undefined ? s.owner : card.querySelector('[data-field=owner]').value;
        row.querySelector('[data-show=owner]').textContent = owner || '';
      }
    }
    const meter = document.getElementById('meter');
    if (meter && D.refs.length) { meter.style.width = (100 * fixed / D.refs.length) + '%'; document.getElementById('progress-text').textContent = fixed + ' of ' + D.refs.length + ' fixed (awaiting retest)'; }
  }

  for (const card of cards) {
    card.addEventListener('change', (e) => {
      const f = e.target.dataset.field; if (!f) return;
      const ref = card.dataset.ref; state[ref] = { ...(state[ref] || {}), [f]: e.target.value, updated: new Date().toISOString() };
      save(); paint(); filter();
    });
  }

  let current = 'all';
  function filter() {
    const q = (document.getElementById('q')?.value || '').toLowerCase();
    let n = 0;
    for (const card of cards) {
      const st = (state[card.dataset.ref] || {}).status || 'open';
      const okP = current === 'all' || (current === 'todo' ? st !== 'fixed' : card.dataset.priority === current);
      const show = okP && (!q || card.textContent.toLowerCase().includes(q));
      card.hidden = !show; if (show) n++;
    }
    const shown = document.getElementById('shown'); if (shown) shown.textContent = n === cards.length ? '' : 'Showing ' + n + ' of ' + cards.length + ' findings';
  }
  for (const chip of document.querySelectorAll('.chip')) chip.addEventListener('click', () => {
    current = chip.dataset.filter;
    for (const c of document.querySelectorAll('.chip')) c.setAttribute('aria-pressed', String(c === chip));
    filter();
  });
  document.getElementById('q')?.addEventListener('input', filter);

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); return true; } catch (e) {
      const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
      let ok = false; try { ok = document.execCommand('copy'); } catch (e2) {} ta.remove(); return ok;
    }
  }
  for (const b of document.querySelectorAll('[data-copy]')) b.addEventListener('click', async () => {
    const t = D.tickets[b.dataset.copy]; const s = state[b.dataset.copy] || {};
    const ok = await copy('# ' + t.title + '\\n\\n' + t.body + (s.owner ? '\\n\\nOwner: ' + s.owner : ''));
    toast(ok ? 'Copied ' + b.dataset.copy + ' as a ticket' : 'Copy failed: select the text manually');
  });

  document.getElementById('export').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify({ assessmentId: D.id, exportedAt: new Date().toISOString(), progress: state }, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = D.id + '-progress.json'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
  document.getElementById('import').addEventListener('change', async (e) => {
    const file = e.target.files[0]; if (!file) return;
    try {
      const doc = JSON.parse(await file.text());
      if (doc.assessmentId !== D.id) { toast('That progress file belongs to ' + doc.assessmentId); return; }
      state = doc.progress || {}; save(); paint(); filter(); toast('Progress imported');
    } catch (err) { toast('Could not read that file'); }
    e.target.value = '';
  });

  let opened = [];
  window.addEventListener('beforeprint', () => { opened = [...document.querySelectorAll('details:not([open])')]; opened.forEach((d) => { d.open = true; }); cards.forEach((c) => { c.dataset.wasHidden = c.hidden; c.hidden = false; }); });
  window.addEventListener('afterprint', () => { opened.forEach((d) => { d.open = false; }); cards.forEach((c) => { c.hidden = c.dataset.wasHidden === 'true'; }); });
  document.getElementById('print').addEventListener('click', () => window.print());
  document.getElementById('copy-exec').addEventListener('click', async () => toast(await copy(D.exec) ? 'Executive summary copied' : 'Copy failed: select the text manually'));
  const root = document.documentElement;
  document.getElementById('theme').addEventListener('click', () => {
    const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
    root.dataset.theme = dark ? 'light' : 'dark';
    try { localStorage.setItem('mcpready:theme', root.dataset.theme); } catch (e) {}
  });
  const links = [...document.querySelectorAll('.toc a')];
  if (links.length) links[0].classList.add('on');
  if (links.length && 'IntersectionObserver' in window) {
    const io = new IntersectionObserver((es) => { for (const e of es) if (e.isIntersecting) links.forEach((l) => l.classList.toggle('on', l.hash === '#' + e.target.id)); }, { rootMargin: '-80px 0px -70% 0px' });
    links.forEach((l) => { const h = document.getElementById(l.hash.slice(1)); if (h) io.observe(h); });
  }
  paint(); filter();
})();
</script>
</body></html>
`;
}
