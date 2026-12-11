#!/usr/bin/env node
// Rebuild src/local/advisories.json from the GitHub Advisory Database:
// every reviewed advisory and malware report for an npm or PyPI package
// whose name mentions MCP. Run it before a release:
//
//   GITHUB_TOKEN=$(gh auth token) node scripts/update-advisories.mjs
//
// The scanner itself never goes online; this script is the only part that
// does, and only when a maintainer runs it. Malware reports are numerous,
// so a full run takes a while.

import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const OUT = fileURLToPath(new URL('../src/local/advisories.json', import.meta.url));
const SINCE = '2025-01-01';
const MCP_NAME = /mcp|modelcontextprotocol/i;
const ECOSYSTEMS = { npm: 'npm', pip: 'pypi' };

const token = process.env.GITHUB_TOKEN;
if (!token) {
  console.error('Set GITHUB_TOKEN, for example: GITHUB_TOKEN=$(gh auth token) node scripts/update-advisories.mjs');
  process.exit(1);
}

async function* pages(url) {
  let next = url;
  while (next) {
    const res = await fetch(next, { headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28' } });
    if (!res.ok) throw new Error(`${res.status} ${res.statusText} for ${next}`);
    yield await res.json();
    next = /<([^>]+)>;\s*rel="next"/.exec(res.headers.get('link') || '')?.[1] || null;
  }
}

const entries = [];
for (const [ghEco, eco] of Object.entries(ECOSYSTEMS)) {
  for (const type of ['reviewed', 'malware']) {
    const url = `https://api.github.com/advisories?type=${type}&ecosystem=${ghEco}&published=%3E%3D${SINCE}&per_page=100`;
    let n = 0;
    for await (const page of pages(url)) {
      if (++n % 25 === 0) process.stderr.write(`  ${ghEco} ${type}: ${n} pages, ${entries.length} MCP entries so far\n`);
      for (const a of page) {
        if (a.withdrawn_at) continue;
        for (const v of a.vulnerabilities || []) {
          const name = v.package?.name;
          if (!name || !MCP_NAME.test(name)) continue;
          entries.push({
            ecosystem: eco,
            name: eco === 'pypi' ? normalisePyName(name) : name,
            range: v.vulnerable_version_range || null,
            fixed: v.first_patched_version || null,
            id: a.cve_id || a.ghsa_id,
            ghsa: a.ghsa_id,
            severity: type === 'malware' ? 'critical' : (a.severity === 'unknown' ? 'medium' : a.severity),
            malware: type === 'malware' || undefined,
            summary: a.summary,
            ref: a.html_url,
          });
        }
      }
    }
  }
}

const seen = new Set();
const unique = entries
  .filter((e) => { const k = `${e.ecosystem}|${e.name}|${e.ghsa}|${e.range}`; if (seen.has(k)) return false; seen.add(k); return true; })
  .sort((a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.name.localeCompare(b.name) || a.ghsa.localeCompare(b.ghsa));

writeFileSync(OUT, `${JSON.stringify({ source: 'GitHub Advisory Database', generated: new Date().toISOString().slice(0, 10), since: SINCE, advisories: unique }, null, 1)}\n`);
console.log(`Wrote ${unique.length} advisories for ${new Set(unique.map((e) => e.name)).size} packages to src/local/advisories.json`);

function normalisePyName(n) { return n.toLowerCase().replace(/[-_.]+/g, '-'); }
