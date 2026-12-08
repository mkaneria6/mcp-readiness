// Orchestrates a scan: connect, run checks, compute the grade.

import { HttpMcpClient, StdioMcpClient } from './mcp-client.js';
import { Results } from './results.js';
import { checkTransport, checkAuthorization, checkSecurityTxt } from './checks/remote.js';
import { checkProtocol, checkUnknownMethod, checkTools } from './checks/tools.js';
import { gatherSurface, checkSurface, skipSurface } from './checks/surface.js';
import { runActiveChecks, skipActiveChecks } from './checks/active.js';
import { checkRepo } from './checks/repo.js';
import { checkLock, buildLock, writeLock } from './lock.js';
import { score } from './score.js';
import { VERSION } from './version.js';
import { contactedHosts, withHostLog } from './http.js';
import { addReproduceSteps } from './reproduce.js';

export async function scan(options) {
  const ctx = { options: { timeoutMs: 10000, lockPath: 'mcp-tools.lock.json', ...options }, results: new Results(), trace: [], notes: [] };
  const target = options.url || (options.stdio ? `stdio: ${options.stdio}` : null);
  const meta = { tool: `mcpready ${VERSION}`, target, repo: options.repo || null, startedAt: new Date().toISOString(), mode: null, protocolVersion: null, serverInfo: null, toolCount: null, active: Boolean(options.active) };

  const hosts = new Set();
  contactedHosts.clear();
  await withHostLog(hosts, async () => {
    if (options.url) await scanHttp(ctx, meta);
    else if (options.stdio) await scanStdio(ctx, meta);
    if (options.repo) checkRepo(ctx, options.repo);
  });

  meta.contactedHosts = [...hosts];
  if (options.url) addReproduceSteps(ctx.results.items, { url: options.url, mode: meta.mode, protocolVersion: meta.protocolVersion, token: options.token, headers: options.headers });
  meta.finishedAt = new Date().toISOString();
  return { meta, results: ctx.results.items, score: score(ctx.results.items), notes: ctx.notes, trace: ctx.trace };
}

async function scanHttp(ctx, meta) {
  const { url, token, headers, timeoutMs } = ctx.options;
  try { new URL(url); } catch { throw new Error(`Not a valid URL: ${url}`); }

  // 1. Probe without credentials, exactly as a new client would.
  const anon = new HttpMcpClient(url, { headers, timeoutMs });
  let probe = await anon.connect();
  if (!probe.connected && !probe.authRequired) {
    throw new Error(`Could not talk MCP to ${url}: ${probe.error}`);
  }
  checkTransport(ctx, url, probe.response);

  let client = anon;
  let toolsSeen = [];
  let listing = null;
  if (probe.connected) {
    listing = await anon.listTools();
    toolsSeen = listing.tools;
    if (listing.authRequired) {
      // Discovery is open but listing tools needs a token: treat the server as
      // requiring authorization, judged on the response to tools/list.
      ctx.notes.push(`The server answers ${anon.mode === 'legacy' ? 'initialize' : 'server/discover'} without credentials but requires authorization for tools/list.`);
      probe = { connected: false, authRequired: true, response: listing.response };
      listing = null;
      toolsSeen = [];
    }
  }
  await checkAuthorization(ctx, url, probe, toolsSeen);
  await checkSecurityTxt(ctx, url);

  // 2. Authenticated session for protocol and tool checks.
  if (probe.authRequired) {
    if (!token) {
      ctx.notes.push('The server requires authorization. Pass --token <access token> (a test account is fine) to scan protocol and tool checks.');
      for (const id of ['MCP-P01', 'MCP-P02', 'MCP-P03', 'MCP-L01', 'MCP-L02', 'MCP-L03', 'MCP-L04', 'MCP-L05', 'MCP-L06', 'MCP-L07', 'MCP-L08', 'MCP-L09', 'MCP-L10', 'MCP-S01', 'MCP-S02', 'MCP-S03']) {
        ctx.results.add(id, 'skip', 'Needs --token: the server requires authorization.');
      }
      if (ctx.options.active) await runActiveChecks(ctx, anon, { authRequired: true });
      else skipActiveChecks(ctx, 'Run with --active (only on servers you own or may test).');
      return;
    }
    client = new HttpMcpClient(url, { token, headers, timeoutMs });
    const authed = await client.connect();
    if (!authed.connected) throw new Error(`Connected without a token got a 401 challenge, but the supplied token was also refused: ${authed.error || `HTTP ${authed.response?.status}`}`);
    listing = await client.listTools();
  }

  meta.mode = client.mode;
  meta.protocolVersion = client.protocolVersion;
  meta.serverInfo = client.serverInfo;
  checkProtocol(ctx, client);
  await checkUnknownMethod(ctx, client);
  meta.toolCount = listing.tools.length;
  checkTools(ctx, listing.tools, listing.error);
  finishLock(ctx, meta, listing.tools);
  await inspectSurface(ctx, meta, client, { anonymous: !probe.authRequired });

  if (ctx.options.active) await runActiveChecks(ctx, client, { authRequired: probe.authRequired });
  else skipActiveChecks(ctx, 'Run with --active (only on servers you own or may test).');
  await client.close();
}

async function scanStdio(ctx, meta) {
  const client = new StdioMcpClient(ctx.options.stdio, { timeoutMs: ctx.options.timeoutMs });
  const conn = await client.connect();
  if (!conn.connected) {
    await client.close();
    throw new Error(`Could not talk MCP over stdio: ${conn.error}`);
  }
  meta.mode = client.mode;
  meta.protocolVersion = client.protocolVersion;
  meta.serverInfo = client.serverInfo;
  ctx.notes.push('stdio servers take credentials from the environment, so OAuth and transport checks do not apply.');
  checkProtocol(ctx, client);
  await checkUnknownMethod(ctx, client);
  const listing = await client.listTools();
  meta.toolCount = listing.tools.length;
  checkTools(ctx, listing.tools, listing.error);
  finishLock(ctx, meta, listing.tools);
  await inspectSurface(ctx, meta, client, { anonymous: false });
  await client.close();
}

async function inspectSurface(ctx, meta, client, { anonymous }) {
  const surface = await gatherSurface(client, { readContent: ctx.options.readContent !== false });
  meta.promptCount = surface.prompts.length;
  meta.resourceCount = surface.resources.length;
  meta.resourceTemplateCount = surface.templates.length;
  checkSurface(ctx, surface, { anonymous });
}

function finishLock(ctx, meta, tools) {
  checkLock(ctx, tools);
  if (ctx.options.updateLock) {
    writeLock(ctx.options.lockPath, buildLock(meta.target, meta.protocolVersion, tools));
    ctx.notes.push(`Wrote ${ctx.options.lockPath}. Commit it; future scans will flag any change to these tool definitions.`);
  }
}
