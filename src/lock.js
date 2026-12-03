// Tool-definition pinning. A SHA-256 fingerprint of each tool's name,
// description, input and output schemas and annotations is written to a lockfile; later
// scans flag any silent change ("rug-pull" protection).

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { VERSION } from './version.js';

export function stableStringify(value) {
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

const sha = (v) => createHash('sha256').update(stableStringify(v)).digest('hex');

export function fingerprintTools(tools) {
  const out = {};
  for (const t of tools) {
    out[t.name] = {
      sha256: sha({ name: t.name, description: t.description ?? null, inputSchema: t.inputSchema ?? null, annotations: t.annotations ?? null, outputSchema: t.outputSchema ?? null }),
      fields: {
        description: sha(t.description ?? null),
        inputSchema: sha(t.inputSchema ?? null),
        annotations: sha(t.annotations ?? null),
        outputSchema: sha(t.outputSchema ?? null),
      },
    };
  }
  return out;
}

export function buildLock(target, protocolVersion, tools) {
  const fingerprints = fingerprintTools(tools);
  return {
    lockfileVersion: 1,
    generatedBy: `mcpready ${VERSION}`,
    generatedAt: new Date().toISOString(),
    target,
    protocolVersion,
    digest: sha(fingerprints),
    tools: fingerprints,
  };
}

export function compareWithLock(lockPath, tools) {
  if (!existsSync(lockPath)) return { exists: false };
  let lock;
  try { lock = JSON.parse(readFileSync(lockPath, 'utf8')); } catch (e) { return { exists: true, error: `could not parse ${lockPath}: ${e.message}` }; }
  const current = fingerprintTools(tools);
  const before = lock.tools || {};
  const added = Object.keys(current).filter((n) => !before[n]);
  const removed = Object.keys(before).filter((n) => !current[n]);
  const changed = [];
  for (const n of Object.keys(current)) {
    if (!before[n] || before[n].sha256 === current[n].sha256) continue;
    // Lockfiles written before a field was fingerprinted (e.g. outputSchema)
    // have no hash for it: compare only the fields the lock recorded, so an
    // upgrade alone never reports every tool as changed.
    const recorded = before[n].fields ? Object.keys(current[n].fields).filter((f) => f in before[n].fields) : Object.keys(current[n].fields);
    const fields = recorded.filter((f) => before[n].fields?.[f] !== current[n].fields[f]);
    if (before[n].fields && fields.length === 0) continue;
    changed.push({ name: n, fields });
  }
  return { exists: true, added, removed, changed, lockedAt: lock.generatedAt };
}

export function writeLock(lockPath, lock) {
  writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
}

export function checkLock(ctx, tools) {
  const path = ctx.options.lockPath;
  if (ctx.options.updateLock) {
    ctx.results.add('MCP-L10', 'pass', `Pinned ${tools.length} tool definition(s) to ${path}.`);
    return;
  }
  const cmp = compareWithLock(path, tools);
  if (!cmp.exists) {
    ctx.results.add('MCP-L10', 'info', `No lockfile at ${path}. Run with --update-lock to pin today's tool definitions.`);
    return;
  }
  if (cmp.error) {
    ctx.results.add('MCP-L10', 'warn', cmp.error);
    return;
  }
  const details = [
    ...cmp.changed.map((c) => `changed: ${c.name} (${c.fields.join(', ')})`),
    ...cmp.added.map((n) => `added: ${n}`),
    ...cmp.removed.map((n) => `removed: ${n}`),
  ];
  if (!details.length) ctx.results.add('MCP-L10', 'pass', `All ${tools.length} tool definition(s) match the lockfile from ${cmp.lockedAt}.`);
  else ctx.results.add('MCP-L10', cmp.changed.length ? 'fail' : 'warn', `${details.length} difference(s) since the lockfile from ${cmp.lockedAt}.`, { details });
}
