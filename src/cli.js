import { writeFileSync, appendFileSync } from 'node:fs';

// GitHub's step-summary file must be appended to, not replaced.
function appendOrWrite(file, text) {
  if (process.env.GITHUB_STEP_SUMMARY && file === process.env.GITHUB_STEP_SUMMARY) appendFileSync(file, text);
  else writeFileSync(file, text);
}
import { parseArgs } from 'node:util';
import { resolve } from 'node:path';
import { scan } from './scan.js';
import { scanLocal } from './local/scan-local.js';
import { renderSlack } from './report/slack.js';
import { renderTerminal } from './report/terminal.js';
import { renderMarkdown } from './report/markdown.js';
import { renderSarif } from './report/sarif.js';
import { exitCodeFor } from './score.js';
import { CHECKS, CATEGORY_ORDER } from './checks/registry.js';
import { VERSION } from './version.js';

const HELP = `mcpready ${VERSION} — scan an MCP server for enterprise readiness

Usage
  mcpready scan <url>                 Scan a remote (Streamable HTTP) MCP server
  mcpready scan --stdio "<command>"   Start a local stdio server and scan it
  mcpready scan --repo <dir>          Static checks on the server's source code
  mcpready local                      Check every MCP server your AI tools use on this computer
                                      (Claude, Cursor, VS Code, Windsurf, Codex, Gemini, Copilot, Cline…)
  mcpready checks                     List every check and the rule it cites

Options
  --token <token>          Access token for servers that require OAuth (use a test account)
  --header "Name: value"   Extra HTTP header, repeatable
  --active                 Also run active tests (invalid tokens, bad Origin, malformed input).
                           Only use on servers you own or have written permission to test.
  --foreign-token <token>  With --active: a valid token issued for a DIFFERENT resource,
                           to prove the server rejects it (audience validation)
  --lock <file>            Lockfile for tool-definition pinning (default mcp-tools.lock.json)
  --update-lock            Write the current tool definitions to the lockfile
  --format <fmt>           terminal (default), markdown, json, sarif or slack
  --output <file>          Write the report to a file instead of stdout
  --report <fmt>:<file>    Also write a report in another format, repeatable
                           (for example --report sarif:mcpready.sarif --report markdown:report.md)
  --sarif-path <file>      Repository file that server findings point to in SARIF
  --fail-on <severity>     Exit 1 if a check fails at this severity or above:
                           high (default), medium, low, info, none
  --timeout <ms>           Per-request timeout (default 10000)
  --verbose                Show passed details and skipped checks

Options for "local"
  --project <dir>          Also check project configs in this folder (default: current folder)
  --no-project             Only check user-level configs
  --no-ports               Don't look for MCP servers listening on this computer
  --no-skills              Don't scan agent skills
  --skills <dir>           Also scan skills in this folder, repeatable
  --connect                Start/contact each configured server to inspect its tools.
                           This RUNS the configured commands; use only with configs you trust.
  -v, --version            Print the version
  -h, --help               Show this help

Examples
  npx mcp-readiness scan https://mcp.example.com/mcp
  npx mcp-readiness scan https://mcp.example.com/mcp --token "$TEST_TOKEN" --format markdown --output report.md
  npx mcp-readiness scan --stdio "node dist/server.js" --repo . --update-lock
  npx mcp-readiness scan http://localhost:3000/mcp --active --fail-on medium
  npx mcp-readiness local
  npx mcp-readiness local --format slack | pbcopy
`;

export async function main(argv) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        token: { type: 'string' },
        header: { type: 'string', multiple: true },
        active: { type: 'boolean' },
        'foreign-token': { type: 'string' },
        stdio: { type: 'string' },
        repo: { type: 'string' },
        lock: { type: 'string' },
        'update-lock': { type: 'boolean' },
        format: { type: 'string' },
        output: { type: 'string' },
        report: { type: 'string', multiple: true },
        'sarif-path': { type: 'string' },
        'fail-on': { type: 'string' },
        timeout: { type: 'string' },
        verbose: { type: 'boolean' },
        project: { type: 'string' },
        'no-project': { type: 'boolean' },
        'no-ports': { type: 'boolean' },
        'no-skills': { type: 'boolean' },
        skills: { type: 'string', multiple: true },
        connect: { type: 'boolean' },
        home: { type: 'string' },
        version: { type: 'boolean', short: 'v' },
        help: { type: 'boolean', short: 'h' },
      },
    });
  } catch (e) {
    process.stderr.write(`${e.message}\n\n${HELP}`);
    return 2;
  }
  const { values: o, positionals } = parsed;
  if (o.version) { process.stdout.write(`${VERSION}\n`); return 0; }
  const [command, url] = positionals;
  if (o.help || !command) { process.stdout.write(HELP); return 0; }

  if (command === 'checks') {
    for (const cat of CATEGORY_ORDER) {
      process.stdout.write(`\n${cat}\n`);
      for (const c of CHECKS.filter((x) => x.category === cat)) process.stdout.write(`  ${c.id}  ${c.severity.padEnd(6)}  ${c.title}\n            ${c.ref}\n`);
    }
    process.stdout.write('\n');
    return 0;
  }
  if (command !== 'scan' && command !== 'local') {
    process.stderr.write(`Unknown command "${command}".\n\n${HELP}`);
    return 2;
  }
  if (command === 'scan' && !url && !o.stdio && !o.repo) {
    process.stderr.write('Give a server URL, --stdio "<command>", or --repo <dir>.\n');
    return 2;
  }
  const format = o.format || 'terminal';
  if (!['terminal', 'markdown', 'json', 'sarif', 'slack'].includes(format)) {
    process.stderr.write(`Unknown --format "${format}".\n`);
    return 2;
  }
  const failOn = o['fail-on'] || 'high';
  if (!['high', 'medium', 'low', 'info', 'none'].includes(failOn)) {
    process.stderr.write(`Unknown --fail-on "${failOn}".\n`);
    return 2;
  }
  const headers = {};
  for (const h of o.header || []) {
    const i = h.indexOf(':');
    if (i < 1) { process.stderr.write(`Bad --header "${h}" (expected "Name: value").\n`); return 2; }
    headers[h.slice(0, i).trim().toLowerCase()] = h.slice(i + 1).trim();
  }
  const extraReports = [];
  for (const spec of o.report || []) {
    const i = spec.indexOf(':');
    const fmt = i > 0 ? spec.slice(0, i) : '';
    if (!['markdown', 'md', 'json', 'sarif', 'slack'].includes(fmt) || !spec.slice(i + 1)) {
      process.stderr.write(`Bad --report "${spec}" (expected markdown:<file>, json:<file> or sarif:<file>).\n`);
      return 2;
    }
    extraReports.push({ format: fmt === 'md' ? 'markdown' : fmt, file: spec.slice(i + 1) });
  }
  if (o['foreign-token'] && !o.active) {
    process.stderr.write('--foreign-token only runs with --active.\n');
    return 2;
  }

  let report;
  try {
    if (command === 'local') {
      if (o.connect && format === 'terminal') process.stderr.write('mcpready: --connect starts every configured stdio server and contacts every remote one.\n');
      report = await scanLocal({
        home: o.home ? resolve(o.home) : undefined,
        project: o['no-project'] ? false : resolve(o.project || process.cwd()),
        ports: !o['no-ports'],
        skills: !o['no-skills'],
        skillDirs: (o.skills || []).map((d) => resolve(d)),
        connect: Boolean(o.connect),
        timeoutMs: o.timeout ? Number(o.timeout) : undefined,
      });
    } else report = await scan({
      url,
      stdio: o.stdio,
      repo: o.repo,
      token: o.token,
      headers,
      active: Boolean(o.active),
      foreignToken: o['foreign-token'],
      lockPath: o.lock || 'mcp-tools.lock.json',
      updateLock: Boolean(o['update-lock']),
      timeoutMs: o.timeout ? Number(o.timeout) : 10000,
    });
  } catch (e) {
    process.stderr.write(`mcpready: ${e.message}\n`);
    return 2;
  }

  const render = (fmt, opts = {}) => {
    if (fmt === 'json') return JSON.stringify(report, null, 2);
    if (fmt === 'markdown') return renderMarkdown(report);
    if (fmt === 'slack') return renderSlack(report);
    if (fmt === 'sarif') return renderSarif(report, { anchorPath: o['sarif-path'] || o.lock || 'mcp-tools.lock.json' });
    return renderTerminal(report, { verbose: o.verbose, ...opts });
  };
  for (const r of extraReports) appendOrWrite(r.file, `${render(r.format)}\n`);
  const text = render(format, { color: o.output ? false : undefined });

  if (o.output) {
    writeFileSync(o.output, `${text}\n`);
    if (format !== 'terminal') process.stdout.write(renderTerminal(report, { verbose: o.verbose }) + `\n  Report written to ${o.output}\n\n`);
  } else {
    process.stdout.write(`${text}\n`);
  }
  return exitCodeFor(report.results, failOn);
}
