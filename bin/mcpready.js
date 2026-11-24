#!/usr/bin/env node
import { main } from '../src/cli.js';

const [major, minor] = process.versions.node.split('.').map(Number);
if (major < 18 || (major === 18 && minor < 17)) {
  process.stderr.write(`mcpready needs Node.js 18.17 or newer (you have ${process.versions.node}).\n`);
  process.exit(2);
}

// Piping into `head` closes stdout early; that is not an error.
process.stdout.on('error', (e) => { if (e.code === 'EPIPE') process.exit(process.exitCode ?? 0); throw e; });

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (err) => { process.stderr.write(`mcpready: unexpected error: ${err.stack || err}\n`); process.exitCode = 2; },
);
