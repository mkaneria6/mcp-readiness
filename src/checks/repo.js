// Static checks on the server's source repository (--repo <dir>).

import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { join, relative } from 'node:path';
import { spawnSync } from 'node:child_process';
import { SIGNATURES, maskMatch, entropy, INTERPOLATED } from '../local/secrets.js';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', 'vendor', '.venv', 'venv', '__pycache__', '.next', 'coverage', 'target', '.turbo', '.cache']);
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_FILES = 5000;

const SECRET_PATTERNS = [
  ...SIGNATURES,
  { re: /\b(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token|password)\b\s*[:=]\s*['"][A-Za-z0-9_\-+/=]{20,}['"]/i, label: 'hard-coded credential' },
];

function* walk(root, dir = root, count = { n: 0 }) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (count.n >= MAX_FILES) return;
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) yield* walk(root, full, count);
    } else if (e.isFile()) {
      count.n++;
      yield full;
    }
  }
}

function readText(path) {
  try {
    if (statSync(path).size > MAX_FILE_BYTES) return null;
    const buf = readFileSync(path);
    if (buf.includes(0)) return null; // binary
    return buf.toString('utf8');
  } catch {
    return null;
  }
}

// A URL with a password pointing at this machine or a docker-compose service
// (`postgres://postgres:postgres@localhost/app`, `…@db:5432/app`) is local dev
// setup, not a leaked credential. Real hosts — and high-entropy secrets even on
// short internal/Kubernetes service names — are still reported.
export function isLocalDevUrl(line, m) {
  const host = line.slice(m.index + m[0].length).match(/^(\[[^\]]*\]|[^:/?#\s'"`,;)]+)/)?.[1]?.toLowerCase() || '';
  if (/^(localhost|127(\.\d+){3}|0\.0\.0\.0|\[::1\]|host\.docker\.internal)$/.test(host)) return true;
  if (/^[a-z0-9_-]+$/.test(host)) {
    const pw = m[0].match(/:\/\/[^:\s/@]+:([^@\s]+)@/)?.[1] || '';
    return !(pw.length >= 16 && entropy(pw) >= 3.5);
  }
  return false;
}

// List files to scan: in a git repo, respect .gitignore while still scanning
// tracked files (even if later ignored) and untracked non-ignored files.
function listRepoFiles(root) {
  const git = spawnSync('git', ['-C', root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], { encoding: 'utf8', timeout: 5000, maxBuffer: 16 * 1024 * 1024 });
  if (git.status === 0 && git.stdout !== undefined) {
    return git.stdout.split('\0').filter(Boolean).slice(0, MAX_FILES).map((rel) => join(root, rel)).filter((f) => existsSync(f));
  }
  return [...walk(root)];
}

export function checkRepo(ctx, root) {
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    for (const id of ['MCP-R01', 'MCP-R02', 'MCP-R03', 'MCP-R04', 'MCP-R05']) ctx.results.add(id, 'skip', `${root} is not a directory.`);
    return;
  }

  const files = listRepoFiles(root);

  // R01 secrets
  const findings = [];
  const locations = [];
  for (const file of files) {
    const rel = relative(root, file);
    if (/(^|[\\/])(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|.*\.min\.js|.*\.map)$/.test(rel)) continue;
    const text = readText(file);
    if (!text) continue;
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      for (const p of SECRET_PATTERNS) {
        const m = lines[i].match(p.re);
        // `${DB_PASSWORD}`, `$TOKEN`, `%TOKEN%`, `{{ token }}` are references, not secrets.
        if (m && !INTERPOLATED.test(m[0]) && !/example|placeholder|your[_-]?key|xxxx|<.*>|dummy|changeme/i.test(lines[i])
          && !(/URL/.test(p.label) && isLocalDevUrl(lines[i], m))) {
          findings.push(`${rel}:${i + 1} ${p.label} (${maskMatch(m[0], p.label)})`);
          locations.push({ file: rel, line: i + 1 });
        }
      }
    }
  }
  ctx.results.add('MCP-R01', findings.length ? 'fail' : 'pass', findings.length ? `${findings.length} possible secret(s) committed.` : 'No secrets matched.', { details: findings.slice(0, 50), locations: locations.slice(0, 50) });

  // R02 dependency pinning
  const depIssues = [];
  const pkgPath = join(root, 'package.json');
  let pkg = null;
  if (existsSync(pkgPath)) {
    try { pkg = JSON.parse(readFileSync(pkgPath, 'utf8')); } catch { depIssues.push('package.json is not valid JSON'); }
  }
  if (pkg) {
    const hasLock = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'].some((f) => existsSync(join(root, f)));
    const depCount = Object.keys(pkg.dependencies || {}).length + Object.keys(pkg.devDependencies || {}).length;
    if (!hasLock && depCount) depIssues.push('no npm/pnpm/yarn/bun lockfile committed');
    for (const [name, range] of Object.entries(pkg.dependencies || {})) {
      if (/^[\^~*]|^latest$|^x$|\|\||^>=?/.test(String(range))) depIssues.push(`${name}@${range} (open range)`);
    }
  }
  for (const req of ['requirements.txt', 'requirements-prod.txt']) {
    const p = join(root, req);
    if (!existsSync(p)) continue;
    for (const line of readFileSync(p, 'utf8').split(/\r?\n/)) {
      const l = line.trim();
      if (!l || l.startsWith('#') || l.startsWith('-')) continue;
      if (!l.includes('==')) depIssues.push(`${req}: ${l} (not pinned with ==)`);
    }
  }
  if (existsSync(join(root, 'pyproject.toml')) && !['uv.lock', 'poetry.lock', 'pdm.lock', 'Pipfile.lock'].some((f) => existsSync(join(root, f))) && !existsSync(join(root, 'requirements.txt'))) {
    depIssues.push('pyproject.toml without a lockfile (uv.lock, poetry.lock, pdm.lock)');
  }
  if (!pkg && !existsSync(join(root, 'pyproject.toml')) && !existsSync(join(root, 'requirements.txt')) && !existsSync(join(root, 'go.mod'))) {
    ctx.results.add('MCP-R02', 'skip', 'No package.json, pyproject.toml, requirements.txt or go.mod found.');
  } else {
    ctx.results.add('MCP-R02', depIssues.length ? 'warn' : 'pass', depIssues.length ? `${depIssues.length} dependency pinning issue(s).` : 'Lockfile present and direct dependencies pinned.', { details: depIssues.slice(0, 40) });
  }

  // R03 install scripts
  if (pkg) {
    const hooks = ['preinstall', 'install', 'postinstall'].filter((h) => pkg.scripts?.[h]);
    ctx.results.add('MCP-R03', hooks.length ? 'warn' : 'pass', hooks.length ? `package.json runs ${hooks.join(', ')} scripts at install time.` : 'No install-time scripts.', { details: hooks.map((h) => `${h}: ${pkg.scripts[h]}`) });
  } else {
    ctx.results.add('MCP-R03', 'skip', 'No package.json.');
  }

  // R04 security policy
  const policy = ['SECURITY.md', '.github/SECURITY.md', 'docs/SECURITY.md'].find((f) => existsSync(join(root, f)));
  ctx.results.add('MCP-R04', policy ? 'pass' : 'warn', policy ? `Found ${policy}.` : 'No SECURITY.md.');

  // R05 committed .env
  const envFiles = [];
  for (const file of files) {
    const rel = relative(root, file);
    if (/(^|[\\/])\.env(\.(local|production|prod|development|dev|staging))?$/.test(rel)) envFiles.push(rel);
  }
  ctx.results.add('MCP-R05', envFiles.length ? 'fail' : 'pass', envFiles.length ? `${envFiles.length} .env file(s) in the repository.` : 'No .env files committed.', { details: envFiles });
}
