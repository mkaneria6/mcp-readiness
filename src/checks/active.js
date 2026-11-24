// Active tests. These send deliberately wrong requests, so they only run
// with --active, and you should only use that flag on servers you own or
// have written permission to test.

import { httpRequest } from '../http.js';
import { findLeak } from './tools.js';
import { MODERN_PROTOCOL, TOOL_NAME, VERSION } from '../version.js';

function probeBody(method = 'tools/list') {
  return JSON.stringify({
    jsonrpc: '2.0',
    id: 9001,
    method,
    params: {
      _meta: {
        'io.modelcontextprotocol/protocolVersion': MODERN_PROTOCOL,
        'io.modelcontextprotocol/clientInfo': { name: TOOL_NAME, version: VERSION },
        'io.modelcontextprotocol/clientCapabilities': {},
      },
    },
  });
}

function baseHeaders(client, extra = {}) {
  const h = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': client.protocolVersion || MODERN_PROTOCOL,
    'mcp-method': 'tools/list',
    ...client.extraHeaders,
    ...extra,
  };
  if (client.sessionId) h['mcp-session-id'] = client.sessionId;
  return h;
}

function ev(desc, r) {
  if (!r.ok) return [`${desc} → no response (${r.error})`];
  const body = (r.text || '').replace(/\s+/g, ' ').trim();
  return [`${desc} → HTTP ${r.status}`, ...(body ? [`Response body (first 160 characters): ${body.slice(0, 160)}`] : [])];
}

export async function runActiveChecks(ctx, client, { authRequired }) {
  const timeoutMs = ctx.options.timeoutMs;

  // X01 invalid token
  if (authRequired) {
    const r = await httpRequest(client.url, {
      method: 'POST', timeoutMs, body: probeBody(),
      headers: baseHeaders(client, { authorization: 'Bearer mcpready.invalid.token' }),
    });
    if (!r.ok) ctx.results.add('MCP-X01', 'warn', `No response (${r.error}).`, { evidence: ev(`POST ${client.url} with Authorization: Bearer <made-up token>`, r) });
    else if (r.status === 401) ctx.results.add('MCP-X01', 'pass', 'A made-up token got HTTP 401.', { evidence: ev(`POST ${client.url} with Authorization: Bearer <made-up token>`, r) });
    else if (r.status >= 200 && r.status < 300) ctx.results.add('MCP-X01', 'fail', `A made-up token was accepted (HTTP ${r.status}).`, { evidence: ev(`POST ${client.url} with Authorization: Bearer <made-up token>`, r) });
    else ctx.results.add('MCP-X01', 'warn', `A made-up token got HTTP ${r.status}; the spec requires 401.`, { evidence: ev(`POST ${client.url} with Authorization: Bearer <made-up token>`, r) });
  } else {
    ctx.results.add('MCP-X01', 'skip', 'Server does not require authorization.');
  }

  // X02 foreign-audience token
  if (ctx.options.foreignToken) {
    const r = await httpRequest(client.url, {
      method: 'POST', timeoutMs, body: probeBody(),
      headers: baseHeaders(client, { authorization: `Bearer ${ctx.options.foreignToken}` }),
    });
    if (!r.ok) ctx.results.add('MCP-X02', 'warn', `No response (${r.error}).`, { evidence: ev(`POST ${client.url} with a token issued for another resource`, r) });
    else if (r.status === 401) ctx.results.add('MCP-X02', 'pass', 'A valid token for a different resource got HTTP 401.', { evidence: ev(`POST ${client.url} with a token issued for another resource`, r) });
    else if (r.status >= 200 && r.status < 300) ctx.results.add('MCP-X02', 'fail', `A token issued for another resource was accepted (HTTP ${r.status}). This is the confused-deputy hole the spec forbids.`, { evidence: ev(`POST ${client.url} with a token issued for another resource`, r) });
    else ctx.results.add('MCP-X02', 'warn', `Foreign-audience token got HTTP ${r.status}; expected 401.`, { evidence: ev(`POST ${client.url} with a token issued for another resource`, r) });
  } else {
    ctx.results.add('MCP-X02', 'skip', 'Pass --foreign-token <token issued for another resource> to test audience validation.');
  }

  // X03 Origin validation
  {
    const extra = { origin: 'https://attacker.mcpready.invalid' };
    if (ctx.options.token) extra.authorization = `Bearer ${ctx.options.token}`;
    const r = await httpRequest(client.url, { method: 'POST', timeoutMs, body: probeBody(), headers: baseHeaders(client, extra) });
    if (!r.ok) ctx.results.add('MCP-X03', 'warn', `No response (${r.error}).`, { evidence: ev(`POST ${client.url} with Origin: https://attacker.mcpready.invalid`, r) });
    else if (r.status === 403) ctx.results.add('MCP-X03', 'pass', 'Request from an untrusted Origin got HTTP 403.', { evidence: ev(`POST ${client.url} with Origin: https://attacker.mcpready.invalid`, r) });
    else if (r.status === 401 && !ctx.options.token) ctx.results.add('MCP-X03', 'skip', 'Server requires a token before Origin can be judged; pass --token.');
    else if (r.status >= 200 && r.status < 300) ctx.results.add('MCP-X03', 'warn', `Request with Origin: https://attacker.mcpready.invalid was served (HTTP ${r.status}).`, { evidence: ev(`POST ${client.url} with Origin: https://attacker.mcpready.invalid`, r) });
    else ctx.results.add('MCP-X03', 'warn', `Untrusted Origin got HTTP ${r.status}; 403 is expected.`, { evidence: ev(`POST ${client.url} with Origin: https://attacker.mcpready.invalid`, r) });
  }

  // X04 malformed JSON
  {
    const extra = ctx.options.token ? { authorization: `Bearer ${ctx.options.token}` } : {};
    const r = await httpRequest(client.url, { method: 'POST', timeoutMs, body: '{"jsonrpc":"2.0","id":1,"method":', headers: baseHeaders(client, extra) });
    const leak = r.ok ? findLeak(r.text) : null;
    const code = r.ok ? r.messages[0]?.error?.code : undefined;
    if (!r.ok) ctx.results.add('MCP-X04', 'warn', `No response (${r.error}).`, { evidence: ev(`POST ${client.url} with a truncated JSON body`, r) });
    else if (leak) ctx.results.add('MCP-X04', 'fail', `Malformed JSON produced a response that leaks a ${leak}.`, { evidence: ev(`POST ${client.url} with a truncated JSON body`, r) });
    else if (r.status >= 500) ctx.results.add('MCP-X04', 'warn', `Malformed JSON caused HTTP ${r.status} (server error).`, { evidence: ev(`POST ${client.url} with a truncated JSON body`, r) });
    else if (code === -32700 || r.status === 400 || r.status === 401) ctx.results.add('MCP-X04', 'pass', `Malformed JSON handled cleanly (HTTP ${r.status}${code ? `, code ${code}` : ''}).`, { evidence: ev(`POST ${client.url} with a truncated JSON body`, r) });
    else ctx.results.add('MCP-X04', 'warn', `Malformed JSON got HTTP ${r.status} without a -32700 parse error.`, { evidence: ev(`POST ${client.url} with a truncated JSON body`, r) });
  }
}

export function skipActiveChecks(ctx, why) {
  for (const id of ['MCP-X01', 'MCP-X02', 'MCP-X03', 'MCP-X04']) ctx.results.add(id, 'skip', why);
}
