// `mcpready local`: inventory and check every MCP server the AI tools on
// this computer are configured to use. Nothing leaves the machine unless
// --connect is given.

import { readFileSync, statSync, existsSync } from 'node:fs';
import { homedir, hostname } from 'node:os';
import { createHmac } from 'node:crypto';
import { dirname, relative, isAbsolute, sep } from 'node:path';
import { spawnSync } from 'node:child_process';
import { Results } from '../results.js';
import { score } from '../score.js';
import { VERSION } from '../version.js';
import { isLocalhost } from '../http.js';
import { HttpMcpClient, StdioMcpClient } from '../mcp-client.js';
import { checkTools } from '../checks/tools.js';
import { clientConfigs, extractServers, normaliseServer } from './clients.js';
import { parseJsonc, parseTomlSubset } from './parse.js';
import { findSecretsInServer, secretFixHint, redactText, mask } from './secrets.js';
import { launchedPackage, advisoriesFor, ADVISORY_SNAPSHOT } from './packages.js';
import { probeListeners } from './ports.js';
import { skillRoots, scanSkills } from './skills.js';
import { ruleFiles, scanRuleFiles } from './rules.js';
import { gatherSurface, checkSurface, skipSurface, mergeSurfaces } from '../checks/surface.js';

export async function scanLocal(options = {}) {
  const home = options.home || homedir();
  const project = options.project === false ? null : (options.project || process.cwd());
  const results = new Results();
  const notes = [];
  const show = (p) => tidyPath(p, home);

  // 1. Discover configs
  const defs = clientConfigs({ home, project, platform: options.platform, appData: options.appData ?? process.env.APPDATA, env: options.env || process.env });
  const files = [];
  const seen = new Set();
  for (const def of defs) {
    if (seen.has(def.path) || !existsSync(def.path)) continue;
    seen.add(def.path);
    let doc = null; let error = null;
    try {
      const text = readFileSync(def.path, 'utf8');
      // An empty file is a tool that was installed but never configured: no servers, not an error.
      doc = !text.trim() ? {} : def.format === 'toml' ? parseTomlSubset(text) : parseJsonc(text);
    } catch (e) { error = e.message.split('\n')[0]; }
    const entries = error ? [] : extractServers(def, doc).map((e) => ({ ...e, server: normaliseServer(e.server) }));
    let mode = null;
    try { mode = statSync(def.path).mode; } catch { /* ignore */ }
    files.push({ ...def, display: show(def.path), error, entries, mode, doc });
  }
  const servers = files.flatMap((f) => f.entries.map((e) => ({ ...e, file: f })));
  for (const f of files.filter((x) => x.error)) notes.push(`Could not parse ${f.display}: ${f.error}`);

  // 2. Config checks
  const secretFingerprints = checkSecrets(results, files, servers, home, options.fleetKey);
  checkUrls(results, servers);
  checkPackages(results, servers);
  checkPermissions(results, files, options.platform || process.platform);
  checkAutoApprove(results, servers);

  // 3. Listeners
  if (options.ports === false) {
    results.add('MCP-N01', 'skip', 'Port probing turned off (--no-ports).');
  } else {
    const listeners = await probeListeners(options.portOptions || {});
    checkListeners(results, listeners);
    options._listeners = listeners;
  }

  // 4. Skills
  if (options.skills === false) {
    results.add('MCP-K01', 'skip', 'Skill scanning turned off (--no-skills).');
    results.add('MCP-K02', 'skip', 'Skill scanning turned off (--no-skills).');
  } else {
    const roots = skillRoots({ home, project, extra: options.skillDirs || [] });
    const sk = scanSkills(roots, show);
    options._skills = sk.skills;
    if (!sk.skills.length) {
      results.add('MCP-K01', 'skip', 'No skills found.');
      results.add('MCP-K02', 'skip', 'No skills found.');
    } else {
      results.add('MCP-K01', sk.hidden.length ? 'fail' : 'pass', sk.hidden.length ? `Invisible characters in ${sk.hidden.length} skill file(s).` : `${sk.skills.length} skill(s) checked; no hidden characters.`, { details: sk.hidden, locations: sk.locations });
      const strong = sk.risky.filter((r) => r.strong);
      const status = strong.length ? 'fail' : sk.risky.length ? 'warn' : 'pass';
      results.add('MCP-K02', status, sk.risky.length ? `${sk.risky.length} passage(s) to review across ${sk.skills.length} skill(s).` : `${sk.skills.length} skill(s) checked; nothing risky found.`, { details: sk.risky.map((r) => r.text) });
    }
  }

  // 5. AI rule and instruction files
  if (options.rules === false) {
    results.add('MCP-K03', 'skip', 'Rule-file scanning turned off (--no-rules).');
    results.add('MCP-K04', 'skip', 'Rule-file scanning turned off (--no-rules).');
  } else {
    const rf = ruleFiles({ home, project, platform: options.platform, appData: options.appData ?? process.env.APPDATA, extra: options.ruleDirs || [] });
    options._rules = rf;
    if (!rf.length) {
      results.add('MCP-K03', 'skip', 'No AI rule or instruction files found.');
      results.add('MCP-K04', 'skip', 'No AI rule or instruction files found.');
    } else {
      const r = scanRuleFiles(rf, show);
      const tools = [...new Set(rf.map((f) => f.tool))].join(', ');
      results.add('MCP-K03', r.hidden.length ? 'fail' : 'pass', r.hidden.length ? `Invisible characters in ${r.hidden.length} place(s) across AI rule files.` : `${rf.length} rule file(s) checked (${tools}); no hidden characters.`, { details: r.hidden, locations: r.locations });
      const status = r.strong.length ? 'fail' : r.weak.length ? 'warn' : 'pass';
      results.add('MCP-K04', status, r.strong.length ? `${r.strong.length} instruction(s) in rule files that work against the user.` : r.weak.length ? `${r.weak.length} passage(s) in rule files worth a human look.` : `${rf.length} rule file(s) checked; nothing risky found.`, { details: [...r.strong, ...r.weak] });
    }
  }

  // 6. Optional: connect and inspect tools
  if (options.connect) await connectAndInspect(results, servers, notes, options);

  const inventory = files.map((f) => ({
    client: f.client, scope: f.scope, file: f.display, error: f.error,
    servers: f.entries.map((e) => ({ name: e.name, origin: e.origin, transport: e.server.transport, target: inventoryTarget(e.server), disabled: e.server.disabled, ...(packageOf(e.server) ? { package: packageOf(e.server) } : {}), ...(e.server.url ? { url: redactUrl(e.server.url) } : {}) })),
  }));

  return {
    meta: {
      tool: `mcpready ${VERSION}`, kind: 'local', target: 'this computer', host: process.platform,
      machine: options.machine || hostname(),
      ...(options.fleetKey ? { secretFingerprints } : {}),
      startedAt: options.startedAt || new Date().toISOString(), finishedAt: new Date().toISOString(),
      inventory, listeners: options._listeners || null, skills: (options._skills || []).map((s) => ({ name: s.name, dir: show(s.dir) })),
      serverCount: servers.length, fileCount: files.length, clientCount: new Set(files.map((f) => f.client)).size,
      ruleFiles: (options._rules || []).map((f) => ({ file: show(f.path), tool: f.tool, scope: f.scope })),
      project: project ? show(project) : null, connected: Boolean(options.connect),
    },
    results: results.items,
    score: score(results.items),
    notes,
    trace: [],
  };
}

function packageOf(server) {
  const p = launchedPackage(server.command, server.args);
  return p ? { ecosystem: p.ecosystem, name: p.name, version: p.version || null, pinned: Boolean(p.pinned) } : undefined;
}

function tidyPath(p, home) {
  if (!p) return p;
  if (p === home) return '~';
  if (p.startsWith(`${home}${sep}`)) return `~${p.slice(home.length)}`;
  const rel = relative(process.cwd(), p);
  return rel && !rel.startsWith('..') && !isAbsolute(rel) ? `./${rel}` : p;
}

function label(s) {
  return `${s.file.display} → ${s.name}${s.origin && s.origin !== 'user scope' ? ` (${s.origin})` : ''}`;
}

// What the inventory shows for a server, with every secret masked.
function inventoryTarget(server) {
  if (server.url) return redactUrl(server.url);
  const flagged = new Set();
  for (const h of findSecretsInServer(server)) { const m = h.field.match(/^args\[(\d+)\]$/); if (m) flagged.add(Number(m[1])); }
  const args = server.args.slice(0, 4).map((a, i) => (flagged.has(i) ? redactText(a) === a ? mask(a) : redactText(a) : redactText(a)));
  return [server.command, ...args].filter(Boolean).join(' ') + (server.args.length > 4 ? ' …' : '');
}

function redactUrl(u) {
  try {
    const url = new URL(u);
    if (url.password) url.password = '••••';
    for (const k of [...url.searchParams.keys()]) if (/key|token|secret|auth|sig|pass/i.test(k)) url.searchParams.set(k, '••••');
    return url.toString();
  } catch { return u; }
}

function gitTracked(file) {
  const r = spawnSync('git', ['-C', dirname(file), 'ls-files', '--error-unmatch', file], { encoding: 'utf8', timeout: 3000 });
  return r.status === 0;
}

// With a fleet key (MCPREADY_FLEET_KEY), each secret gets a keyed
// fingerprint: the same secret on two laptops gives the same value, but the
// value cannot be turned back into the secret without the key.
function fleetFingerprint(key, raw) {
  return createHmac('sha256', key).update(String(raw)).digest('hex').slice(0, 20);
}

function checkSecrets(results, files, servers, home, fleetKey) {
  const fingerprints = [];
  const plain = [];
  const committed = [];
  const locations = [];
  for (const s of servers) {
    const hits = findSecretsInServer(s.server);
    for (const h of hits) {
      const line = `${label(s)} · ${h.field}: ${h.label} (${h.masked}) → ${secretFixHint(s.file.client, h.key)}`;
      plain.push(line);
      locations.push({ file: s.file.display, line: 1 });
      if (fleetKey && h.raw) fingerprints.push({ fp: fleetFingerprint(fleetKey, h.raw), label: h.label, masked: h.masked, where: `${label(s)} · ${h.field}` });
      if (s.file.scope === 'project' && gitTracked(s.file.path)) committed.push(`${s.file.display} → ${s.name} · ${h.field}: ${h.label} (${h.masked})`);
    }
  }
  if (!servers.length) {
    results.add('MCP-C01', 'skip', 'No MCP servers configured.');
    results.add('MCP-C02', 'skip', 'No MCP servers configured.');
    return fingerprints;
  }
  results.add('MCP-C01', plain.length ? 'fail' : 'pass', plain.length ? `${plain.length} secret(s) stored in plain text.` : `No plaintext secrets in ${servers.length} server definition(s).`, { details: plain, locations });
  const projectFiles = files.filter((f) => f.scope === 'project' && f.entries.length);
  if (!projectFiles.length) results.add('MCP-C02', 'skip', 'No project-level MCP configs in this folder.');
  else results.add('MCP-C02', committed.length ? 'fail' : 'pass', committed.length ? `${committed.length} ${committed.length === 1 ? 'secret is' : 'secrets are'} in a config file tracked by git.` : 'No secrets in git-tracked project configs.', { details: committed });
  void home;
  return fingerprints;
}

const METADATA_HOSTS = new Set(['169.254.169.254', 'metadata.google.internal', '100.100.100.200', 'fd00:ec2::254', '[fd00:ec2::254]']);

function hostKind(host) {
  const h = host.replace(/^\[|\]$/g, '');
  if (METADATA_HOSTS.has(h) || METADATA_HOSTS.has(host)) return 'metadata';
  if (/^169\.254\./.test(h) || /^fe80:/i.test(h)) return 'link-local';
  if (/^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) || /^f[cd][0-9a-f]{2}:/i.test(h)) return 'private';
  return null;
}

function checkUrls(results, servers) {
  const remote = servers.filter((s) => s.server.url);
  if (!remote.length) {
    results.add('MCP-C03', 'skip', 'No remote (URL) servers configured.');
    results.add('MCP-C04', 'skip', 'No remote (URL) servers configured.');
    return;
  }
  const insecure = [];
  const bad = [];
  const priv = [];
  for (const s of remote) {
    let u;
    try { u = new URL(s.server.url); } catch { continue; }
    if (u.protocol === 'http:' && !isLocalhost(s.server.url)) insecure.push(`${label(s)}: ${redactUrl(s.server.url)}`);
    const kind = hostKind(u.hostname);
    if (kind === 'metadata' || kind === 'link-local') bad.push(`${label(s)}: ${u.hostname} (${kind === 'metadata' ? 'cloud metadata service' : 'link-local address'})`);
    else if (kind === 'private') priv.push(`${label(s)}: ${u.hostname} (private network address — fine if intended)`);
  }
  results.add('MCP-C03', insecure.length ? 'fail' : 'pass', insecure.length ? `${insecure.length} remote server(s) use plain HTTP.` : `All ${remote.length} remote server(s) use HTTPS or localhost.`, { details: insecure });
  if (bad.length) results.add('MCP-C04', 'fail', `${bad.length} server URL(s) point at a metadata or link-local address.`, { details: [...bad, ...priv] });
  else if (priv.length) results.add('MCP-C04', 'info', `${priv.length} server(s) on a private network address.`, { details: priv });
  else results.add('MCP-C04', 'pass', 'No server URLs point at metadata, link-local or private addresses.');
}

function checkPackages(results, servers) {
  const vulns = [];
  const unpinned = [];
  let launched = 0;
  for (const s of servers) {
    const pkg = launchedPackage(s.server.command, s.server.args);
    if (!pkg) continue;
    launched++;
    for (const { adv, certain } of advisoriesFor(pkg)) {
      const ver = pkg.version ? `@${pkg.version}` : ' (unpinned)';
      vulns.push(`${label(s)}: ${pkg.name}${ver} — ${adv.id}: ${adv.summary}${adv.fixed ? `; fixed in ${adv.fixed}` : ''}${certain ? '' : ' (version could not be confirmed offline)'} · ${adv.ref}`);
    }
    if (!pkg.pinned) unpinned.push(`${label(s)}: ${pkg.runner} ${pkg.spec}${pkg.version === 'latest' ? ' (@latest always pulls the newest release)' : ''}`);
  }
  if (!launched) {
    results.add('MCP-C05', 'skip', 'No servers launched through npx, uvx, pipx, pnpm/yarn dlx or docker.');
    results.add('MCP-C06', 'skip', 'No servers launched through a package runner.');
    return;
  }
  results.add('MCP-C05', vulns.length ? 'fail' : 'pass', vulns.length ? `${vulns.length} known-vulnerable or malicious package launch(es).` : `${launched} launched package(s) match none of the ${ADVISORY_SNAPSHOT.count} known MCP package advisories.`, { details: vulns, evidence: [`Advisories: ${ADVISORY_SNAPSHOT.source} snapshot of ${ADVISORY_SNAPSHOT.generated} (${ADVISORY_SNAPSHOT.count} entries), checked offline`] });
  results.add('MCP-C06', unpinned.length ? 'warn' : 'pass', unpinned.length ? `${unpinned.length} of ${launched} launched package(s) are not pinned to a version.` : 'Every launched package is pinned.', { details: unpinned });
}

function checkPermissions(results, files, platform) {
  if (platform === 'win32') { results.add('MCP-C07', 'skip', 'File-permission check applies to macOS and Linux.'); return; }
  const loose = [];
  for (const f of files) {
    if (f.mode == null || !f.entries.some((e) => findSecretsInServer(e.server).length)) continue;
    if (f.mode & 0o044) loose.push(`${f.display} is readable by other accounts (mode ${(f.mode & 0o777).toString(8)}) → chmod 600 ${shellPath(f.display)}`);
  }
  const withSecrets = files.filter((f) => f.entries.some((e) => findSecretsInServer(e.server).length)).length;
  if (!withSecrets) results.add('MCP-C07', 'skip', 'No config files hold plaintext secrets.');
  else results.add('MCP-C07', loose.length ? 'warn' : 'pass', loose.length ? `${loose.length} config file(s) with secrets can be read by other accounts.` : 'Config files with secrets are private to you.', { details: loose });
}

function shellPath(p) {
  if (!/[\s'"$`\\]/.test(p)) return p;
  return p.startsWith('~/') ? `"$HOME/${p.slice(2).replace(/"/g, '\\"')}"` : `"${p.replace(/"/g, '\\"')}"`;
}

function checkAutoApprove(results, servers) {
  const auto = [];
  for (const s of servers) {
    if (s.server.trust) auto.push(`${label(s)}: trust: true (every tool call runs without asking)`);
    const list = s.server.autoApprove;
    if (Array.isArray(list) && list.length) auto.push(`${label(s)}: auto-approves ${list.length} tool(s): ${list.slice(0, 5).join(', ')}${list.length > 5 ? '…' : ''}`);
  }
  if (!servers.length) results.add('MCP-C08', 'skip', 'No MCP servers configured.');
  else results.add('MCP-C08', auto.length ? 'warn' : 'pass', auto.length ? `${auto.length} server(s) skip the approval prompt.` : 'No server is set to auto-approve tool calls.', { details: auto });
}

function checkListeners(results, listeners) {
  if (!listeners.length) { results.add('MCP-N01', 'pass', 'No MCP servers found listening on common local ports.'); return; }
  const exposed = [];
  const localOnly = [];
  for (const l of listeners) {
    const who = l.proc ? ` · ${l.proc.process} (PID ${l.proc.pid})` : '';
    const what = l.inspector && !l.serverInfo ? 'MCP Inspector default port' : `MCP server${l.serverInfo?.name ? ` "${l.serverInfo.name}"` : ''}`;
    const line = `port ${l.port}: ${what}, ${l.auth ? 'requires login' : 'no login'}${who}`;
    if (l.reachableFrom.length && !l.auth) exposed.push(`${line} — reachable from your network at ${l.reachableFrom.map((a) => `${a}:${l.port}`).join(', ')}`);
    else localOnly.push(`${line} — ${l.reachableFrom.length ? 'reachable from your network' : 'this computer only'}`);
  }
  if (exposed.length) results.add('MCP-N01', 'fail', `${exposed.length} MCP server(s) without login can be reached by other devices on your network.`, { details: [...exposed, ...localOnly] });
  else results.add('MCP-N01', 'pass', `${listeners.length} local MCP listener(s) found; none exposed to the network without login.`, { details: localOnly });
}

async function connectAndInspect(results, servers, notes, options) {
  const tools = [];
  const errors = [];
  const surfaces = [];
  const readContent = options.readContent !== false;
  for (const s of servers.filter((x) => !x.server.disabled)) {
    const prefix = (t) => ({ ...t, name: `${s.name}/${t.name}` });
    try {
      if (s.server.url) {
        const headers = Object.fromEntries(Object.entries(s.server.headers).filter(([, v]) => typeof v === 'string' && !/\$\{/.test(v)).map(([k, v]) => [k.toLowerCase(), v]));
        const c = new HttpMcpClient(s.server.url, { headers, timeoutMs: options.timeoutMs || 15000 });
        const conn = await c.connect();
        if (!conn.connected) { errors.push(`${s.name}: ${conn.authRequired ? 'requires login (skipped)' : conn.error}`); continue; }
        const l = await c.listTools();
        tools.push(...l.tools.map(prefix));
        surfaces.push({ server: s.name, surface: await gatherSurface(c, { readContent }) });
        await c.close();
      } else if (s.server.command) {
        const env = Object.fromEntries(Object.entries(s.server.env).map(([k, v]) => [k, String(v)]));
        const c = new StdioMcpClient({ command: s.server.command, args: s.server.args }, { timeoutMs: options.timeoutMs || 15000, env });
        const conn = await c.connect();
        if (!conn.connected) { errors.push(`${s.name}: ${conn.error}`); await c.close(); continue; }
        const l = await c.listTools();
        tools.push(...l.tools.map(prefix));
        surfaces.push({ server: s.name, surface: await gatherSurface(c, { readContent }) });
        await c.close();
      }
    } catch (e) { errors.push(`${s.name}: ${e.message}`); }
  }
  if (errors.length) notes.push(`Could not inspect ${errors.length} server(s): ${errors.join('; ')}`);
  const ctx = { results };
  const before = results.items.length;
  checkTools(ctx, tools, tools.length ? null : 'no tools retrieved');
  // Prefixed names ("server/tool") are not real tool names; drop the naming check.
  results.items.splice(before, results.items.length - before, ...results.items.slice(before).filter((r) => r.id !== 'MCP-L02'));
  if (surfaces.length) checkSurface({ results }, mergeSurfaces(surfaces), { anonymous: false });
  else skipSurface({ results }, 'No server could be inspected.');
}
