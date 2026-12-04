import { writeFileSync, appendFileSync, readFileSync } from 'node:fs';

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
import { renderHtml } from './report/html.js';
import { finalizeReport, verifyReport } from './report/finalize.js';
import { loadPolicy, applyPolicy, writeStarterPolicy } from './policy.js';
import { loadBaseline, compareWithBaseline } from './baseline.js';
import { applyProfile, isProfile, PROFILES, describeProfile } from './profiles.js';
import { OWASP_MCP, OWASP_GAPS, NIST, MAPPING } from './checks/frameworks.js';
import { renderTerminal } from './report/terminal.js';
import { renderMarkdown } from './report/markdown.js';
import { renderSarif } from './report/sarif.js';
import { exitCodeFor, score } from './score.js';
import { CHECKS, CATEGORY_ORDER } from './checks/registry.js';
import { VERSION } from './version.js';
import { initReviewCommand, assessCommand } from './assess/cli-assess.js';
import { keygenCommand, signCommand, verifyCommand, mergeCommand, maybeSign } from './cli-trust.js';
import { loadPrivateKey } from './sign.js';

const HELP = `mcpready ${VERSION} — scan an MCP server for enterprise readiness

Usage
  mcpready scan <url>                 Scan a remote (Streamable HTTP) MCP server
  mcpready scan --stdio "<command>"   Start a local stdio server and scan it
  mcpready scan --repo <dir>          Static checks on the server's source code
  mcpready local                      Check every MCP server, skill and AI rule file your AI tools use
                                      (Claude, Cursor, VS Code, Windsurf, Codex, Gemini, Copilot, Cline…)
  mcpready checks                     List every check and the rule it cites
  mcpready frameworks                 Show which checks map to OWASP MCP Top 10, NSA and NIST
  mcpready profiles                   Show the deployment profiles and what each one changes
  mcpready init-policy [file]         Write a starter approval policy (mcpready.policy.json)
  mcpready verify <file.json>         Check that a JSON report, assessment or fleet report was not edited
                                      (--public-key <signer.pub> also checks who signed it)

Fleet audits (one "mcpready local --format json" per machine, then combine)
  mcpready merge <reports or folders…>
                                      Company-wide view: MCP servers in use and where, shadow
                                      (unapproved) servers, vulnerable packages, secrets reused
                                      across machines, the problems failing most
    --approved <approved.json>        JSON list of approved servers, e.g. ["npm:@modelcontextprotocol/*",
                                      "url:https://mcp.linear.app/*"]; everything else is shadow MCP
    --public-key <key.pub>            Only accept machine reports signed with this key
    --allow-unverified                Include reports whose fingerprint or signature fails (marked)
    --format html|json|terminal, --output <file>, --report json:<file>

Signing (Ed25519, offline)
  mcpready keygen [name]              Create name.key (private) and name.pub (share with clients)
  mcpready sign <file.json> --sign-key <name.key> [--signer "Firm"]
                                      Sign a finished report, assessment or fleet report
  --sign-key <name.key> --signer "Firm"
                                      Sign while creating: works with scan, local, assess and merge

Client assessments (scan, then a person reviews every flag, then a report)
  mcpready init-review <scan.json> [review.json]
                                      Write a review file listing every flag to decide on
  mcpready assess <scan.json> --review <review.json>
                                      Build the client report: plain-language findings,
                                      remediation plan and live progress tracker (HTML)
    --previous <assessment.json>      Show what was fixed since an earlier assessment
    --draft                           Render even if the review is incomplete (watermarked)
    --report json:<file>              Also save assessment.json (scan + decisions, fingerprinted)

Options
  --token <token>          Access token for servers that require OAuth (use a test account)
  --header "Name: value"   Extra HTTP header, repeatable
  --active                 Also run active tests (invalid tokens, bad Origin, malformed input).
                           Only use on servers you own or have written permission to test.
  --foreign-token <token>  With --active: a valid token issued for a DIFFERENT resource,
                           to prove the server rejects it (audience validation)
  --lock <file>            Lockfile for tool-definition pinning (default mcp-tools.lock.json)
  --update-lock            Write the current tool definitions to the lockfile
  --format <fmt>           terminal (default), html, markdown, json, sarif or slack
  --output <file>          Write the report to a file instead of stdout
  --report <fmt>:<file>    Also write a report in another format, repeatable
                           (for example --report sarif:mcpready.sarif --report markdown:report.md)
  --sarif-path <file>      Repository file that server findings point to in SARIF
  --fail-on <severity>     Exit 1 if a check fails at this severity or above:
                           high (default), medium, low, info, none
  --profile <name>         How the server is deployed: standard (default), public, internal,
                           enterprise or dev. Decides which checks apply and how strict they are.
  --policy <file>          Apply an approval policy: accepted risks, required checks,
                           minimum grade. Prints PASS/FAIL and sets the exit code.
  --baseline <file>        Compare with an earlier JSON report: new and resolved findings
  --fail-on-new            Exit 1 if --baseline shows new findings at or above --fail-on
  --prepared-for <name>    Client or buyer name shown on HTML reports
  --assessor <name>        Person or firm shown as the assessor on HTML reports
  --no-content             Don't read resource contents or prompt text (lists are still checked)
  --timeout <ms>           Per-request timeout (default 10000)
  --verbose                Show passed details and skipped checks

Options for "local"
  --project <dir>          Also check project configs in this folder (default: current folder)
  --no-project             Only check user-level configs
  --no-ports               Don't look for MCP servers listening on this computer
  --no-skills              Don't scan agent skills
  --skills <dir>           Also scan skills in this folder, repeatable
  --no-rules               Don't scan AI rule files (CLAUDE.md, AGENTS.md, .cursorrules,
                           Copilot instructions, Windsurf/Cline/Roo/Kiro rules…)
  --rules <dir>            Also scan rule files in this folder, repeatable
  --machine <name>         Name this machine in the report (default: its hostname)
  MCPREADY_FLEET_KEY=…     Environment variable. When the same value is set on every
                           machine, secrets get keyed fingerprints so "mcpready merge"
                           can find a secret copied between machines. The secret itself
                           never leaves the machine.
  --connect                Start/contact each configured server to inspect its tools.
                           This RUNS the configured commands; use only with configs you trust.
  -v, --version            Print the version
  -h, --help               Show this help

Privacy
  No account, no telemetry, and no external analysis service. "scan" contacts only the
  server you name and the authorization server it advertises. "local" reads files on
  this computer and connects only to this computer's own addresses (unless --connect).

Examples
  npx @mkaneria6/mcp-readiness scan https://mcp.example.com/mcp
  npx @mkaneria6/mcp-readiness scan https://mcp.example.com/mcp --token "$TEST_TOKEN" --format markdown --output report.md
  npx @mkaneria6/mcp-readiness scan --stdio "node dist/server.js" --repo . --update-lock
  npx @mkaneria6/mcp-readiness scan http://localhost:3000/mcp --active --fail-on medium
  npx @mkaneria6/mcp-readiness local
  npx @mkaneria6/mcp-readiness local --format slack | pbcopy
  npx @mkaneria6/mcp-readiness scan https://mcp.example.com/mcp --policy mcpready.policy.json \\
      --format html --output readiness-report.html --report json:readiness-report.json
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
        'no-content': { type: 'boolean' },
        'no-rules': { type: 'boolean' },
        rules: { type: 'string', multiple: true },
        home: { type: 'string' },
        policy: { type: 'string' },
        profile: { type: 'string' },
        baseline: { type: 'string' },
        'fail-on-new': { type: 'boolean' },
        'prepared-for': { type: 'string' },
        assessor: { type: 'string' },
        review: { type: 'string' },
        previous: { type: 'string' },
        draft: { type: 'boolean' },
        'sign-key': { type: 'string' },
        signer: { type: 'string' },
        'public-key': { type: 'string' },
        approved: { type: 'string' },
        'allow-unverified': { type: 'boolean' },
        machine: { type: 'string' },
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

  if (command === 'profiles') {
    for (const [name, p] of Object.entries(PROFILES)) {
      process.stdout.write(`\n  ${name.padEnd(11)} ${p.title}\n              ${p.description}\n`);
      for (const line of describeProfile(name)) process.stdout.write(`              · ${line}\n`);
    }
    process.stdout.write('\n  Use: mcpready scan <url> --profile <name>, or "profile" in a policy file.\n\n');
    return 0;
  }

  if (command === 'checks') {
    for (const cat of CATEGORY_ORDER) {
      process.stdout.write(`\n${cat}\n`);
      for (const c of CHECKS.filter((x) => x.category === cat)) process.stdout.write(`  ${c.id}  ${c.severity.padEnd(6)}  ${c.title}\n            ${c.ref}\n`);
    }
    process.stdout.write('\n');
    return 0;
  }
  if (command === 'frameworks') {
    process.stdout.write(`\nOWASP MCP Top 10 ${OWASP_MCP.version}  ${OWASP_MCP.url}\n`);
    for (const [code, name] of Object.entries(OWASP_MCP.items)) {
      const ids = Object.entries(MAPPING).filter(([, m]) => m.owasp.includes(code)).map(([id]) => id);
      process.stdout.write(`  ${code}  ${name}\n        ${ids.length ? ids.join(', ') : `not assessed: ${OWASP_GAPS[code] || ''}`}\n`);
    }
    process.stdout.write(`\nNIST ${NIST.version} (related controls)\n`);
    for (const [ctl, name] of Object.entries(NIST.controls)) {
      const ids = Object.entries(MAPPING).filter(([, m]) => m.nist.includes(ctl)).map(([id]) => id);
      process.stdout.write(`  ${ctl.padEnd(9)} ${name}\n            ${ids.join(', ')}\n`);
    }
    process.stdout.write('\nA mapping means the check gathers evidence for that requirement, not that passing it satisfies the requirement.\n\n');
    return 0;
  }
  if (command === 'init-policy') {
    const file = url || 'mcpready.policy.json';
    try { writeStarterPolicy(file); } catch (e) { process.stderr.write(`mcpready: ${e.message}\n`); return 2; }
    process.stdout.write(`Wrote ${file}. Edit it, then run: mcpready scan <url> --policy ${file}\n`);
    return 0;
  }
  const out = (t) => process.stdout.write(t);
  const errOut = (t) => process.stderr.write(t);
  if (command === 'init-review') return initReviewCommand(positionals, out, errOut);
  if (command === 'assess') return assessCommand(positionals, o, out, errOut);
  if (command === 'keygen') return keygenCommand(positionals, out, errOut);
  if (command === 'sign') return signCommand(positionals, o, out, errOut);
  if (command === 'verify') return verifyCommand(positionals, o, out, errOut);
  if (command === 'merge') return mergeCommand(positionals, o, out, errOut);
  if (command !== 'scan' && command !== 'local') {
    process.stderr.write(`Unknown command "${command}".\n\n${HELP}`);
    return 2;
  }
  if (command === 'scan' && !url && !o.stdio && !o.repo) {
    process.stderr.write('Give a server URL, --stdio "<command>", or --repo <dir>.\n');
    return 2;
  }
  const format = o.format || 'terminal';
  if (!['terminal', 'markdown', 'json', 'sarif', 'slack', 'html'].includes(format)) {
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
    if (!['markdown', 'md', 'json', 'sarif', 'slack', 'html'].includes(fmt) || !spec.slice(i + 1)) {
      process.stderr.write(`Bad --report "${spec}" (expected html:, markdown:, json:, sarif: or slack: followed by a file name).\n`);
      return 2;
    }
    extraReports.push({ format: fmt === 'md' ? 'markdown' : fmt, file: spec.slice(i + 1) });
  }
  if (o['foreign-token'] && !o.active) {
    process.stderr.write('--foreign-token only runs with --active.\n');
    return 2;
  }
  if (o['fail-on-new'] && !o.baseline) {
    process.stderr.write('--fail-on-new needs --baseline <previous report.json>.\n');
    return 2;
  }
  let policy = null;
  let baseline = null;
  try {
    if (o.policy) policy = loadPolicy(o.policy);
    if (o.baseline) baseline = loadBaseline(o.baseline);
  } catch (e) {
    process.stderr.write(`mcpready: ${e.message}\n`);
    return 2;
  }
  const profile = o.profile || policy?.profile || null;
  if (profile && !isProfile(profile)) {
    process.stderr.write(`mcpready: unknown profile "${profile}". Choose one of: ${Object.keys(PROFILES).join(', ')}.\n`);
    return 2;
  }
  if (o.profile && command === 'local') {
    process.stderr.write('mcpready: --profile applies to mcpready scan (how a server is deployed), not to mcpready local.\n');
    return 2;
  }

  if (o['sign-key']) {
    try { loadPrivateKey(o['sign-key']); } catch (e) { process.stderr.write(`mcpready: ${e.message}\n`); return 2; }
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
        rules: !o['no-rules'],
        ruleDirs: (o.rules || []).map((d) => resolve(d)),
        readContent: !o['no-content'],
        machine: o.machine,
        fleetKey: process.env.MCPREADY_FLEET_KEY || undefined,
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
      readContent: !o['no-content'],
      timeoutMs: o.timeout ? Number(o.timeout) : 10000,
    });
  } catch (e) {
    process.stderr.write(`mcpready: ${e.message}\n`);
    return 2;
  }

  if (command !== 'local') {
    applyProfile(report, profile || 'standard');
    report.score = score(report.results);
  }
  if (baseline) compareWithBaseline(report, baseline, o.baseline);
  if (policy) applyPolicy(report, o['fail-on-new'] ? { ...policy, blockNewFindings: true } : policy);
  finalizeReport(report);
  maybeSign(report, o);

  const render = (fmt, opts = {}) => {
    if (fmt === 'json') return JSON.stringify(report, null, 2);
    if (fmt === 'html') return renderHtml(report, { preparedFor: o['prepared-for'], assessor: o.assessor });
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
  if (report.gate) return report.gate.decision === 'PASS' ? 0 : 1;
  if (o['fail-on-new'] && report.diff) {
    if (failOn === 'none') return 0;
    const order = ['info', 'low', 'medium', 'high'];
    return report.diff.newFindings.some((f) => f.status === 'fail' && order.indexOf(f.severity) >= order.indexOf(failOn)) ? 1 : 0;
  }
  return exitCodeFor(report.results, failOn);
}
