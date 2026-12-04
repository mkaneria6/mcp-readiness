// Starts the two demo servers, scans them, and writes a sample evidence report:
//   mcpready-demo/insecure-server.html   HTML report with a policy decision and a risk acceptance
//   mcpready-demo/insecure-server.json   the same report as JSON (check it with `mcpready verify`)
//   mcpready-demo/good-server.html       a server that passes
// Run: npm run demo:report

import { mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import { startBadServer } from './bad-server.mjs';
import { startGoodServer, GOOD_TOKEN, FOREIGN_TOKEN } from './good-server.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(process.cwd(), 'mcpready-demo');
mkdirSync(out, { recursive: true });

const run = (args) => new Promise((resolve) => {
  const p = spawn(process.execPath, [join(root, 'bin', 'mcpready.js'), ...args], { stdio: ['ignore', 'ignore', 'inherit'] });
  p.on('close', resolve);
});

const bad = await startBadServer();
const good = await startGoodServer();
try {
  await run(['scan', bad.url, '--active', '--profile', 'enterprise', '--lock', join('mcpready-demo', 'insecure.lock.json'),
    '--policy', join(root, 'examples', 'mcpready.policy.json'),
    '--prepared-for', 'Acme Corp security review (example)', '--assessor', 'Your name or firm',
    '--format', 'html', '--output', join(out, 'insecure-server.html'),
    '--report', `json:${join(out, 'insecure-server.json')}`]);
  await run(['scan', good.url, '--token', GOOD_TOKEN, '--active', '--foreign-token', FOREIGN_TOKEN, '--profile', 'enterprise',
    '--lock', join('mcpready-demo', 'good.lock.json'), '--policy', join(root, 'examples', 'mcpready.policy.json'),
    '--prepared-for', 'Acme Corp security review (example)', '--assessor', 'Your name or firm',
    '--format', 'html', '--output', join(out, 'good-server.html')]);
} finally {
  bad.server.close();
  good.server.close();
}
process.stdout.write(`\nSample reports written to ${out}\n  open ${join(out, 'insecure-server.html')}\n  open ${join(out, 'good-server.html')}\n\n`);
