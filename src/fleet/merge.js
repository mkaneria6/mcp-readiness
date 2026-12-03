// `mcpready merge`: roll many `mcpready local` reports (one per laptop,
// collected with Jamf, Intune, a login script…) into one fleet view:
// which MCP servers and skills are in use where, which are not approved
// (shadow MCP), secrets reused across machines, and the checks failing most.

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, basename } from 'node:path';
import { createHash } from 'node:crypto';
import { stableStringify } from '../lock.js';
import { verifyReport } from '../report/finalize.js';
import { verifySignature } from '../sign.js';
import { advisoriesFor } from '../local/packages.js';
import { CHECK_BY_ID } from '../checks/registry.js';
import { VERSION } from '../version.js';

export const FLEET_SCHEMA_VERSION = '1.0';
const MAX_DETAILS = 40;
const SEV = { high: 3, medium: 2, low: 1, info: 0 };

// Files and folders (one level deep) → list of JSON file paths.
export function expandInputs(inputs) {
  const files = [];
  for (const p of inputs) {
    let st;
    try { st = statSync(p); } catch { throw new Error(`no such file or folder: ${p}`); }
    if (st.isDirectory()) for (const f of readdirSync(p).sort()) { if (/\.json$/i.test(f)) files.push(join(p, f)); }
    else files.push(p);
  }
  return files;
}

// Identity of a server across machines.
export function serverKey(s) {
  if (s.package?.name) return `${s.package.ecosystem}:${s.package.name}`;
  if (s.url) {
    try { const u = new URL(s.url); return `url:${u.origin}${u.pathname.replace(/\/+$/, '')}`; } catch { return `url:${s.url}`; }
  }
  const cmd = String(s.target || '').split(/\s+/)[0] || s.name;
  return `command:${cmd.split(/[\\/]/).pop()}`;
}

function globToRe(g) {
  return new RegExp(`^${String(g).replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`, 'i');
}

// approved: ["npm:@modelcontextprotocol/*", "url:https://mcp.linear.app/*", "github" (server name)]
export function loadApproved(text, file = 'approved list') {
  let doc;
  try { doc = JSON.parse(text); } catch (e) { throw new Error(`${file} is not valid JSON: ${e.message}`); }
  const list = Array.isArray(doc) ? doc : doc?.approved;
  if (!Array.isArray(list) || list.some((x) => typeof x !== 'string')) throw new Error(`${file} must be a JSON list of strings, or { "approved": [ ... ] }`);
  return list;
}

function isApproved(approved, key, names) {
  if (!approved) return null;
  const res = approved.map(globToRe);
  const bare = key.replace(/^(npm|pypi|docker|url|command):/, '');
  return res.some((re) => re.test(key) || re.test(bare) || [...names].some((n) => re.test(n)));
}

function loadOne(file, { trusted, allowUnverified }) {
  let doc;
  try { doc = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { return { file, problem: `not readable JSON (${e.message.split('\n')[0]})` }; }
  if (doc?.meta?.kind !== 'local') return { file, problem: doc?.kind === 'mcpready-fleet' ? 'is already a fleet report' : 'is not an mcpready local report (run: mcpready local --format json)' };
  const fp = verifyReport(doc);
  const sig = verifySignature(doc, { trusted });
  let problem = null;
  if (!fp.ok) problem = `fingerprint check failed: ${fp.reason}`;
  else if (sig.signed && !sig.ok) problem = `signature check failed: ${sig.reason}`;
  else if (trusted && !sig.ok) problem = `not signed with the trusted key (${sig.reason})`;
  return { file, doc, verified: fp.ok, signature: sig, problem, included: !problem || allowUnverified };
}

export function mergeReports(files, { approved = null, trusted = null, allowUnverified = false, now = new Date() } = {}) {
  const loaded = files.map((f) => loadOne(f, { trusted, allowUnverified }));
  const skipped = loaded.filter((l) => !l.included).map((l) => ({ file: basename(l.file), reason: l.problem }));
  let usable = loaded.filter((l) => l.included);

  // One entry per machine: the newest report wins.
  const byMachine = new Map();
  const replaced = [];
  for (const l of usable) {
    const name = l.doc.meta.machine || basename(l.file).replace(/\.json$/i, '');
    const prev = byMachine.get(name);
    if (!prev || String(l.doc.meta.finishedAt) > String(prev.doc.meta.finishedAt)) { if (prev) replaced.push(basename(prev.file)); byMachine.set(name, { ...l, name }); }
    else replaced.push(basename(l.file));
  }
  usable = [...byMachine.values()].sort((a, b) => a.name.localeCompare(b.name));

  const machines = [];
  const checks = new Map();
  const servers = new Map();
  const skills = new Map();
  const ruleTools = new Map();
  const secrets = new Map();
  let fingerprinted = 0;

  for (const m of usable) {
    const d = m.doc;
    const failing = d.results.filter((r) => r.status === 'fail');
    const warning = d.results.filter((r) => r.status === 'warn');
    const inv = d.meta.inventory || [];
    machines.push({
      name: m.name, file: basename(m.file), reportId: d.meta.reportId, finishedAt: d.meta.finishedAt, platform: d.meta.host,
      grade: d.score?.grade ?? null, score: d.score?.value ?? null,
      clients: [...new Set(inv.map((f) => f.client))], serverCount: inv.reduce((n, f) => n + f.servers.length, 0),
      skillCount: (d.meta.skills || []).length, ruleFileCount: (d.meta.ruleFiles || []).length,
      fail: failing.map((r) => r.id), warn: warning.map((r) => r.id),
      highFails: failing.filter((r) => r.severity === 'high').length,
      verified: m.verified, signed: Boolean(m.signature?.signed && m.signature.ok), signer: m.signature?.signer || null, keyId: m.signature?.keyId || null,
      problem: m.problem || null,
    });

    for (const r of d.results) {
      if (!['fail', 'warn'].includes(r.status)) continue;
      const c = checks.get(r.id) || { id: r.id, title: r.title, severity: r.severity, type: r.type, fail: [], warn: [], details: [], more: 0 };
      c[r.status].push(m.name);
      for (const line of r.details || []) { if (c.details.length < MAX_DETAILS) c.details.push(`${m.name}: ${line}`); else c.more++; }
      checks.set(r.id, c);
    }

    for (const f of inv) {
      for (const s of f.servers) {
        const key = serverKey(s);
        const e = servers.get(key) || { key, names: new Set(), machines: new Set(), clients: new Set(), versions: new Set(), unpinnedOn: new Set(), transport: s.transport, example: s.url || s.target, package: s.package || null, advisories: new Map() };
        e.names.add(s.name); e.machines.add(m.name); e.clients.add(f.client);
        if (s.package) {
          e.versions.add(s.package.version || 'unpinned');
          if (!s.package.pinned) e.unpinnedOn.add(m.name);
          for (const { adv, certain } of advisoriesFor(s.package)) {
            const a = e.advisories.get(adv.id) || { id: adv.id, summary: adv.summary, severity: adv.severity, fixed: adv.fixed, ref: adv.ref, machines: new Set(), uncertain: false };
            a.machines.add(m.name); a.uncertain ||= !certain;
            e.advisories.set(adv.id, a);
          }
        }
        servers.set(key, e);
      }
    }

    for (const s of d.meta.skills || []) {
      const e = skills.get(s.name) || { name: s.name, machines: new Set() };
      e.machines.add(m.name); skills.set(s.name, e);
    }
    for (const r of d.meta.ruleFiles || []) {
      const e = ruleTools.get(r.tool) || { tool: r.tool, machines: new Set(), files: 0 };
      e.machines.add(m.name); e.files++; ruleTools.set(r.tool, e);
    }
    if (Array.isArray(d.meta.secretFingerprints)) {
      fingerprinted++;
      for (const s of d.meta.secretFingerprints) {
        const e = secrets.get(s.fp) || { fp: s.fp, label: s.label, masked: s.masked, machines: new Set(), where: [] };
        e.machines.add(m.name);
        if (e.where.length < 12) e.where.push(`${m.name}: ${s.where}`);
        secrets.set(s.fp, e);
      }
    }
  }

  const total = machines.length;
  const serverList = [...servers.values()].map((e) => ({
    key: e.key, names: [...e.names].sort(), transport: e.transport, example: e.example, package: e.package ? { ecosystem: e.package.ecosystem, name: e.package.name } : null,
    machines: [...e.machines].sort(), machineCount: e.machines.size, clients: [...e.clients].sort(),
    versions: [...e.versions].sort(), unpinnedOn: [...e.unpinnedOn].sort(),
    advisories: [...e.advisories.values()].map((a) => ({ ...a, machines: [...a.machines].sort() })),
    approved: isApproved(approved, e.key, e.names),
  })).sort((a, b) => (b.advisories.length > 0) - (a.advisories.length > 0) || (b.approved === false) - (a.approved === false) || b.machineCount - a.machineCount || a.key.localeCompare(b.key));

  const checkList = [...checks.values()].map((c) => ({ ...c, machineCount: new Set([...c.fail, ...c.warn]).size }))
    .sort((a, b) => (b.fail.length > 0) - (a.fail.length > 0) || SEV[b.severity] - SEV[a.severity] || b.machineCount - a.machineCount || a.id.localeCompare(b.id))
    .map((c) => ({ ...c, title: c.title || CHECK_BY_ID[c.id]?.title || c.id }));

  const reused = [...secrets.values()].filter((s) => s.machines.size > 1).map((s) => ({ ...s, machines: [...s.machines].sort(), machineCount: s.machines.size })).sort((a, b) => b.machineCount - a.machineCount);

  const grades = {};
  for (const m of machines) grades[m.grade ?? '?'] = (grades[m.grade ?? '?'] || 0) + 1;
  const shadow = serverList.filter((s) => s.approved === false);
  const vulnerable = serverList.filter((s) => s.advisories.length);
  const exposed = (checks.get('MCP-N01')?.fail || []).slice().sort();
  const summary = {
    machines: total,
    machinesWithHighFails: machines.filter((m) => m.highFails > 0).length,
    clean: machines.filter((m) => !m.fail.length && !m.warn.length).length,
    grades,
    distinctServers: serverList.length,
    serverInstalls: serverList.reduce((n, s) => n + s.machineCount, 0),
    shadowServers: approved ? shadow.length : null,
    machinesWithShadow: approved ? new Set(shadow.flatMap((s) => s.machines)).size : null,
    vulnerablePackages: vulnerable.length,
    machinesWithVulnerable: new Set(vulnerable.flatMap((s) => s.advisories.flatMap((a) => a.machines))).size,
    machinesExposedOnNetwork: exposed.length,
    reusedSecrets: fingerprinted ? reused.length : null,
    machinesWithSecretFingerprints: fingerprinted,
    skills: skills.size,
    signedReports: machines.filter((m) => m.signed).length,
  };

  const doc = {
    kind: 'mcpready-fleet',
    meta: {
      schemaVersion: FLEET_SCHEMA_VERSION, tool: `mcpready ${VERSION}`, createdAt: now.toISOString(),
      inputs: files.length, skipped, replaced, approvedList: approved, allowUnverified: Boolean(allowUnverified),
      trustedKey: trusted ? true : false,
      period: machines.length ? { from: machines.map((m) => m.finishedAt).sort()[0], to: machines.map((m) => m.finishedAt).sort().at(-1) } : null,
    },
    summary,
    machines: machines.sort((a, b) => b.highFails - a.highFails || (b.fail.length - a.fail.length) || a.name.localeCompare(b.name)),
    checks: checkList,
    servers: serverList,
    skills: [...skills.values()].map((s) => ({ name: s.name, machines: [...s.machines].sort(), machineCount: s.machines.size })).sort((a, b) => b.machineCount - a.machineCount || a.name.localeCompare(b.name)),
    ruleFiles: [...ruleTools.values()].map((r) => ({ tool: r.tool, files: r.files, machineCount: r.machines.size })).sort((a, b) => b.machineCount - a.machineCount),
    reusedSecrets: reused,
    exposedMachines: exposed,
  };
  return stampFleet(doc);
}

function fleetDigest(doc) {
  const copy = JSON.parse(JSON.stringify(doc));
  delete copy.meta.fleetId;
  delete copy.meta.sha256;
  delete copy.signature;
  return createHash('sha256').update(stableStringify(copy)).digest('hex');
}

function stampFleet(doc) {
  const clean = JSON.parse(JSON.stringify(doc));
  const d = fleetDigest(clean);
  clean.meta.sha256 = d;
  clean.meta.fleetId = `MF-${d.slice(0, 12).toUpperCase()}`;
  return clean;
}

export const isFleet = (doc) => doc?.kind === 'mcpready-fleet';

export function verifyFleet(doc) {
  if (!doc?.meta?.sha256) return { ok: false, reason: 'fleet report has no fingerprint' };
  return fleetDigest(doc) === doc.meta.sha256 ? { ok: true } : { ok: false, reason: 'content does not match its fingerprint' };
}
