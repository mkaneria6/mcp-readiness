#!/usr/bin/env node
import { main } from '../src/cli.js';

// Node.js 18 and 20 are end-of-life. 22, 24 and 26 are the supported LTS lines.
const [major] = process.versions.node.split('.').map(Number);
if (major < 22) {
  process.stderr.write(`mcpready needs Node.js 22 or newer, a supported LTS release (you have ${process.versions.node}). Get it from https://nodejs.org\n`);
  process.exit(2);
}

// Piping into `head` closes stdout early; that is not an error.
process.stdout.on('error', (e) => { if (e.code === 'EPIPE') process.exit(process.exitCode ?? 0); throw e; });

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (err) => { process.stderr.write(`mcpready: unexpected error: ${err.stack || err}\n`); process.exitCode = 2; },
);
