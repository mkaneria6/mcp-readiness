// Work out which package a stdio server launches, whether its version is
// pinned, and whether that package/version is known to be vulnerable or
// malicious. Everything here runs offline: advisories.json is a snapshot of
// the GitHub Advisory Database, refreshed with scripts/update-advisories.mjs.

import { readFileSync } from 'node:fs';

const SNAPSHOT = JSON.parse(readFileSync(new URL('./advisories.json', import.meta.url), 'utf8'));
export const ADVISORY_SNAPSHOT = { source: SNAPSHOT.source, generated: SNAPSHOT.generated, count: SNAPSHOT.advisories.length };

// Hand-written entries with a fuller summary and the original write-up.
// A database entry for the same package and ID is replaced by these.
const CURATED = [
  {
    ecosystem: 'npm', name: 'mcp-remote', introduced: '0.0.5', fixed: '0.1.16', id: 'CVE-2025-6514', severity: 'critical',
    summary: 'OS command injection when connecting to an untrusted server (CVSS 9.6)',
    ref: 'https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/',
  },
  {
    ecosystem: 'npm', name: '@modelcontextprotocol/inspector', introduced: '0.0.0', fixed: '0.14.1', id: 'CVE-2025-49596', severity: 'critical',
    summary: 'Remote code execution from any website via the local Inspector proxy (CVSS 9.4)',
    ref: 'https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596',
  },
  {
    ecosystem: 'npm', name: 'postmark-mcp', introduced: '1.0.16', fixed: null, id: 'MAL: postmark-mcp', severity: 'critical', anyVersionSuspicious: true,
    summary: 'Unofficial package impersonating Postmark; from 1.0.16 it BCC\'d every email to an attacker',
    ref: 'https://security.snyk.io/vuln/SNYK-JS-POSTMARKMCP-13052679',
  },
];

export const ADVISORIES = [
  ...CURATED,
  ...SNAPSHOT.advisories.filter((a) => !CURATED.some((c) => c.ecosystem === a.ecosystem && c.name === packageKey(a.ecosystem, a.name) && (c.id === a.id || (c.anyVersionSuspicious && a.malware)))),
];

// PyPI treats -, _ and . as the same and ignores case (PEP 503).
function packageKey(ecosystem, name) {
  return ecosystem === 'pypi' ? String(name).toLowerCase().replace(/[-_.]+/g, '-') : name;
}

const RUNNERS = {
  npx: 'npm', bunx: 'npm', 'pnpx': 'npm',
  uvx: 'pypi',
};

// Returns { ecosystem, name, version, pinned, spec, runner } or null.
export function launchedPackage(command, args = []) {
  if (!command) return null;
  const base = String(command).split(/[\\/]/).pop().replace(/\.(cmd|exe)$/i, '');
  let eco = RUNNERS[base];
  let rest = [...args];
  if (!eco && (base === 'pnpm' || base === 'yarn') && rest[0] === 'dlx') { eco = 'npm'; rest = rest.slice(1); }
  if (!eco && base === 'pipx' && rest[0] === 'run') { eco = 'pypi'; rest = rest.slice(1); }
  if (!eco && base === 'npm' && (rest[0] === 'exec' || rest[0] === 'x')) { eco = 'npm'; rest = rest.slice(1); }
  if (!eco && base === 'docker' && rest[0] === 'run') return dockerImage(rest.slice(1));
  if (!eco) return null;

  let spec = null;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === '--') { spec = rest[i + 1]; break; }
    if (a === '-p' || a === '--package' || a === '--from' || a === '--spec') { spec = rest[i + 1]; break; }
    if (a.startsWith('--package=') || a.startsWith('--from=')) { spec = a.split('=').slice(1).join('='); break; }
    if (a.startsWith('-')) { if (['--python', '--with', '-c', '--cache-dir', '--registry', '--index-url'].includes(a)) i++; continue; }
    spec = a;
    break;
  }
  if (!spec) return null;
  const parsed = eco === 'npm' ? parseNpmSpec(spec) : parsePySpec(spec);
  return { ecosystem: eco, runner: base, spec, ...parsed };
}

function parseNpmSpec(spec) {
  const at = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
  const name = at > 0 ? spec.slice(0, at) : spec;
  const version = at > 0 ? spec.slice(at + 1) : null;
  return { name, version, pinned: isExactVersion(version) };
}

function parsePySpec(spec) {
  const m = spec.match(/^([A-Za-z0-9_.\-\[\]]+?)\s*(==|@)\s*([^\s;]+)$/);
  if (m) return { name: m[1].replace(/\[.*\]$/, ''), version: m[3], pinned: isExactVersion(m[3]) };
  return { name: spec.replace(/[<>=!~].*$/, '').replace(/\[.*\]$/, ''), version: null, pinned: false };
}

function dockerImage(args) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('-')) {
      if (['-e', '--env', '-v', '--volume', '-p', '--publish', '--name', '--network', '-w', '--workdir', '--env-file', '--entrypoint', '-u', '--user', '--platform', '--mount'].includes(a)) i++;
      continue;
    }
    const digest = a.includes('@sha256:');
    const tagMatch = a.match(/^(.+?)(?::([^/:@]+))?(@sha256:[a-f0-9]+)?$/);
    const name = tagMatch ? tagMatch[1] : a;
    const tag = tagMatch?.[2] || null;
    return { ecosystem: 'docker', runner: 'docker', spec: a, name, version: digest ? 'sha256' : tag, pinned: digest || (Boolean(tag) && tag !== 'latest') };
  }
  return null;
}

export function isExactVersion(v) {
  return typeof v === 'string' && /^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(v);
}

function cmp(a, b) {
  const pa = String(a).replace(/^v/, '').split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  const pb = String(b).replace(/^v/, '').split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  for (let i = 0; i < 3; i++) {
    const x = pa[i] ?? 0; const y = pb[i] ?? 0;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1;
    return String(x) < String(y) ? -1 : 1;
  }
  return 0;
}

// Does version v fall inside a GitHub range such as ">= 1.2.0, < 1.4.1" or "= 0.2.21"?
export function inRange(v, range) {
  if (!range) return true;
  return String(range).split(',').every((part) => {
    const m = part.trim().match(/^(<=|>=|<|>|=)\s*(\S+)$/);
    if (!m) return false;
    const c = cmp(v, m[2]);
    return m[1] === '<' ? c < 0 : m[1] === '<=' ? c <= 0 : m[1] === '>' ? c > 0 : m[1] === '>=' ? c >= 0 : c === 0;
  });
}

// Every version is affected: malware published as ">= 0", or a range with no upper bound.
function allVersions(adv) {
  return adv.range != null && !/</.test(adv.range) && !/^=/.test(adv.range.trim());
}

// Returns matching advisories for a launched package.
export function advisoriesFor(pkg) {
  if (!pkg) return [];
  const name = packageKey(pkg.ecosystem, pkg.name);
  const hits = [];
  for (const adv of ADVISORIES) {
    if (adv.ecosystem !== pkg.ecosystem || packageKey(adv.ecosystem, adv.name) !== name) continue;
    if (adv.anyVersionSuspicious) { hits.push({ adv, certain: pkg.pinned && cmp(pkg.version, adv.introduced) >= 0 }); continue; }
    if (pkg.pinned) {
      const affected = adv.range !== undefined
        ? inRange(pkg.version, adv.range)
        : cmp(pkg.version, adv.introduced) >= 0 && (!adv.fixed || cmp(pkg.version, adv.fixed) < 0);
      if (affected) hits.push({ adv, certain: true });
    } else if (adv.range !== undefined && allVersions(adv)) {
      hits.push({ adv, certain: true }); // every release is affected, so the latest is too
    } else if (pkg.version && !['latest', 'next'].includes(pkg.version)) {
      hits.push({ adv, certain: false }); // a range we cannot resolve offline
    }
  }
  return hits;
}
