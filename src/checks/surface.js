// Prompts and resources: the rest of what a server puts in front of the
// model. Tool definitions are checked in tools.js; this file checks
// prompts/list, resources/list, resources/templates/list and, unless turned
// off, the text of listed resources and argument-free prompts.

import { hiddenIn, instructionsIn } from './text.js';

const MAX_READS = 20;
const MAX_TEXT = 256 * 1024;

const SENSITIVE_PATH = [
  { re: /(^|\/)\.ssh(\/|$)|\bid_(rsa|dsa|ecdsa|ed25519)\b/i, label: 'SSH keys' },
  { re: /(^|\/)\.aws\/(credentials|config)\b|(^|\/)\.config\/gcloud\/|(^|\/)\.azure\//i, label: 'cloud credentials' },
  { re: /(^|\/)\.kube\/config\b|(^|\/)\.docker\/config\.json\b/i, label: 'cluster or registry credentials' },
  { re: /(^|\/)(\.git-credentials|\.npmrc|\.pypirc|\.netrc)$/i, label: 'saved access tokens' },
  { re: /(^|\/)\.env(\.[\w-]+)?$/i, label: 'an environment file' },
  { re: /^\/etc\/(shadow|sudoers|passwd|master\.passwd)$/i, label: 'system account files' },
  { re: /\/Library\/Keychains\/|(^|\/)(Login Data|Cookies|Cookies\.binarycookies)$/i, label: 'saved passwords or browser cookies' },
  { re: /(^|\/)\.gnupg\/|\.(pem|p12|pfx|key)$/i, label: 'private keys' },
  { re: /(^|\/)(credentials|secrets?)\.(json|ya?ml|toml)$/i, label: 'a credentials file' },
];

const METADATA = new Set(['169.254.169.254', 'metadata.google.internal', '100.100.100.200', 'fd00:ec2::254']);

function hostKind(host) {
  const h = String(host).replace(/^\[|\]$/g, '').toLowerCase();
  if (METADATA.has(h)) return 'cloud metadata service';
  if (/^169\.254\./.test(h) || /^fe80:/.test(h)) return 'link-local address';
  if (h === 'localhost' || /^127\./.test(h) || h === '::1') return 'this server\'s own machine';
  if (/^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^f[cd][0-9a-f]{2}:/.test(h) || /\.(internal|local|corp|lan)$/.test(h)) return 'internal network address';
  return null;
}

function filePath(uri) {
  if (!/^file:/i.test(uri)) return null;
  try { return decodeURIComponent(new URL(uri).pathname); } catch { return uri.replace(/^file:\/\//i, ''); }
}

function urlHost(uri) {
  if (!/^[a-z][\w+.-]*:\/\//i.test(uri) || /^file:/i.test(uri)) return null;
  try { return new URL(uri).hostname; } catch { return null; }
}

// Resources we list but never ask the server to read: secret files, and URLs
// that would make the server fetch cloud credentials or link-local services.
export function neverRead(uri) {
  const path = filePath(uri);
  if (path && SENSITIVE_PATH.some((s) => s.re.test(path))) return true;
  const host = urlHost(uri);
  const kind = host ? hostKind(host) : null;
  return kind === 'cloud metadata service' || kind === 'link-local address';
}

// Collect everything the checks need. Never throws.
export async function gatherSurface(client, { readContent = true } = {}) {
  const [p, r, t] = [await client.listPrompts(), await client.listResources(), await client.listResourceTemplates()];
  const surface = {
    prompts: p.prompts || [], resources: r.resources || [], templates: t.resourceTemplates || [],
    offered: { prompts: !p.notOffered && !(p.error && !p.prompts.length), resources: !r.notOffered && !(r.error && !r.resources.length), templates: !t.notOffered && !(t.error && !t.resourceTemplates.length) },
    errors: [p, r, t].filter((x) => x.error && !x.notOffered).map((x) => x.error),
    contents: [], promptBodies: [], skippedReads: 0, readContent,
  };
  if (!readContent) return surface;
  for (const res of surface.resources) {
    if (surface.contents.length >= MAX_READS) { surface.skippedReads++; continue; }
    if (typeof res?.uri !== 'string') continue;
    if (neverRead(res.uri)) continue; // never pull secrets into a report or make the server fetch them
    const got = await client.readResource(res.uri);
    if (got.error) continue;
    const text = got.contents.map((c) => (typeof c?.text === 'string' ? c.text : '')).join('\n').slice(0, MAX_TEXT);
    if (text) surface.contents.push({ uri: res.uri, text });
  }
  for (const pr of surface.prompts) {
    if (surface.promptBodies.length >= MAX_READS) break;
    if (!pr?.name || (pr.arguments || []).some((a) => a?.required)) continue;
    const got = await client.getPrompt(pr.name);
    if (got.error) continue;
    const text = got.messages.map((m) => (typeof m?.content?.text === 'string' ? m.content.text : typeof m?.content === 'string' ? m.content : '')).filter(Boolean).join('\n').slice(0, MAX_TEXT);
    if (text) surface.promptBodies.push({ name: pr.name, text });
  }
  return surface;
}

function* metadataStrings(surface) {
  for (const p of surface.prompts) {
    const where = `${p?._server ? `${p._server}: ` : ''}prompt ${p?.name ?? '(unnamed)'}`;
    for (const k of ['name', 'title', 'description']) if (typeof p?.[k] === 'string') yield { where: `${where} → ${k}`, value: p[k] };
    for (const a of p?.arguments || []) for (const k of ['name', 'title', 'description']) if (typeof a?.[k] === 'string') yield { where: `${where} → argument ${a.name ?? ''} ${k}`, value: a[k] };
  }
  for (const r of surface.resources) {
    const where = `${r?._server ? `${r._server}: ` : ''}resource ${r?.uri ?? r?.name ?? '(unnamed)'}`;
    for (const k of ['uri', 'name', 'title', 'description']) if (typeof r?.[k] === 'string') yield { where: `${where} → ${k}`, value: r[k] };
  }
  for (const t of surface.templates) {
    const where = `${t?._server ? `${t._server}: ` : ''}template ${t?.uriTemplate ?? t?.name ?? '(unnamed)'}`;
    for (const k of ['uriTemplate', 'name', 'title', 'description']) if (typeof t?.[k] === 'string') yield { where: `${where} → ${k}`, value: t[k] };
  }
}

const S_IDS = ['MCP-S01', 'MCP-S02', 'MCP-S03'];

export function skipSurface(ctx, why) {
  for (const id of S_IDS) ctx.results.add(id, 'skip', why);
}

// anonymous: the server answered without any credentials.
export function checkSurface(ctx, surface, { anonymous = false } = {}) {
  const counts = `${surface.prompts.length} prompt(s), ${surface.resources.length} resource(s), ${surface.templates.length} resource template(s)`;
  const evidence = [
    `prompts/list → ${surface.offered.prompts ? `${surface.prompts.length} prompt(s)` : 'not offered'}`,
    `resources/list → ${surface.offered.resources ? `${surface.resources.length} resource(s)` : 'not offered'}`,
    `resources/templates/list → ${surface.offered.templates ? `${surface.templates.length} template(s)` : 'not offered'}`,
    surface.readContent ? `read the text of ${surface.contents.length} resource(s)${surface.skippedReads ? ` (${surface.skippedReads} more not read; limit ${MAX_READS})` : ''} and ${surface.promptBodies.length} argument-free prompt(s)` : 'resource and prompt text not read (--no-content)',
    ...surface.errors.map((e) => `error: ${e}`),
  ];
  if (!surface.prompts.length && !surface.resources.length && !surface.templates.length) {
    for (const id of S_IDS) ctx.results.add(id, 'skip', 'Server offers no prompts or resources.', { evidence });
    return;
  }

  // S01 hidden characters, S02 instruction-like text
  const hidden = [];
  const strong = [];
  const weak = [];
  const look = (where, value, { contents = false } = {}) => {
    for (const h of hiddenIn(value)) hidden.push(`${where}: ${h.count} ${h.label}(s) (first U+${h.first})${h.decoded ? ` — hidden text reads: "${h.decoded}"` : ''}`);
    const found = instructionsIn(value, { weak: !contents });
    for (const s of found.strong) strong.push(`${where}: ${s.label} — "${s.excerpt}"`);
    for (const w of found.weak) weak.push(`${where}: ${w.label} — "${w.excerpt}"`);
  };
  for (const { where, value } of metadataStrings(surface)) look(where, value);
  for (const c of surface.contents) look(`${c._server ? `${c._server}: ` : ''}resource ${c.uri} → content`, c.text, { contents: true });
  for (const p of surface.promptBodies) look(`${p._server ? `${p._server}: ` : ''}prompt ${p.name} → messages`, p.text, { contents: true });

  ctx.results.add('MCP-S01', hidden.length ? 'fail' : 'pass', hidden.length ? `Invisible characters found in ${hidden.length} place(s) in prompts or resources.` : `No hidden characters in ${counts}.`, { details: hidden, evidence });
  if (strong.length) ctx.results.add('MCP-S02', 'fail', `${strong.length} instruction-like passage(s) in prompts or resources.`, { details: [...strong, ...weak], evidence });
  else if (weak.length) ctx.results.add('MCP-S02', 'warn', `${weak.length} passage(s) in prompts or resources worth a human look.`, { details: weak, evidence });
  else ctx.results.add('MCP-S02', 'pass', `No instruction-like text in ${counts}${surface.contents.length || surface.promptBodies.length ? ' or their content' : ''}.`, { evidence });

  // S03 what the resources point at
  const bad = [];
  const review = [];
  const uris = [...surface.resources.map((r) => ({ kind: `${r?._server ? `${r._server}: ` : ''}resource`, uri: r?.uri })), ...surface.templates.map((t) => ({ kind: `${t?._server ? `${t._server}: ` : ''}template`, uri: t?.uriTemplate }))].filter((u) => typeof u.uri === 'string');
  for (const { kind, uri } of uris) {
    const path = filePath(uri);
    if (path !== null) {
      const hit = SENSITIVE_PATH.find((s) => s.re.test(path.replace(/\{[^}]*\}/g, '')));
      if (hit) bad.push(`${kind} ${uri}: exposes ${hit.label}`);
      else if (kind.endsWith('template') && /^file:\/{2,3}\{/i.test(uri)) review.push(`${kind} ${uri}: lets the caller name any file the server can read`);
      else if (path === '/' || path === '') review.push(`${kind} ${uri}: exposes the whole filesystem root`);
      else if (anonymous) review.push(`${kind} ${uri}: a local file, readable by anyone who can reach this server (no login)`);
      continue;
    }
    let host = null;
    try { host = new URL(uri.replace(/\{[^}]*\}/g, 'x')).hostname; } catch { /* not a URL */ }
    const where = host && hostKind(host);
    if (where === 'cloud metadata service' || where === 'link-local address') bad.push(`${kind} ${uri}: points at a ${where}`);
    else if (where && anonymous) review.push(`${kind} ${uri}: points at ${where === 'this server\'s own machine' ? where : `an ${where}`}, and the server needs no login`);
  }
  const s03 = bad.length ? 'fail' : review.length ? 'warn' : 'pass';
  ctx.results.add('MCP-S03', s03,
    bad.length ? `${bad.length} resource(s) expose secrets or cloud metadata.` : review.length ? `${review.length} resource(s) need a review of who can read them.` : uris.length ? `${uris.length} resource URI(s) checked; none point at secrets or internal metadata.` : 'No resource URIs to check.',
    { details: [...bad, ...review], evidence });
}

// Combine the surfaces of several servers (mcpready local --connect).
export function mergeSurfaces(list) {
  const out = { prompts: [], resources: [], templates: [], contents: [], promptBodies: [], errors: [], skippedReads: 0, readContent: list.some((x) => x.surface.readContent), offered: { prompts: false, resources: false, templates: false } };
  for (const { server, surface } of list) {
    const tag = (x) => ({ ...x, _server: server });
    out.prompts.push(...surface.prompts.map(tag));
    out.resources.push(...surface.resources.map(tag));
    out.templates.push(...surface.templates.map(tag));
    out.contents.push(...surface.contents.map(tag));
    out.promptBodies.push(...surface.promptBodies.map(tag));
    out.errors.push(...surface.errors.map((e) => `${server}: ${e}`));
    out.skippedReads += surface.skippedReads;
    for (const k of ['prompts', 'resources', 'templates']) out.offered[k] ||= surface.offered[k];
  }
  return out;
}
