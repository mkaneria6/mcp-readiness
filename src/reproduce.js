// Reproduction steps: a curl command for each finding that came from a
// network request, so a reviewer can check the evidence without mcpready.
// Secrets never appear: the access token becomes $MCP_TOKEN, the foreign
// token $FOREIGN_TOKEN, and values of custom headers become <value>.

import { MODERN_PROTOCOL, LEGACY_PROTOCOL } from './version.js';

const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

function modernBody(method, id = 1) {
  return JSON.stringify({
    jsonrpc: '2.0', id, method,
    params: { _meta: {
      'io.modelcontextprotocol/protocolVersion': MODERN_PROTOCOL,
      'io.modelcontextprotocol/clientInfo': { name: 'curl', version: '1.0' },
      'io.modelcontextprotocol/clientCapabilities': {},
    } },
  });
}

const INIT_BODY = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: LEGACY_PROTOCOL, capabilities: {}, clientInfo: { name: 'curl', version: '1.0' } } });

// One POST to the MCP endpoint.
// auth: 'none' | 'token' | 'foreign' | 'invalid'
function post(ctx, { method = 'tools/list', auth = 'token', extra = [], rawBody, show = '-si', session = false }) {
  const { url, mode, protocolVersion, headerNames } = ctx;
  const legacy = mode === 'legacy';
  const parts = [`curl ${show} -X POST ${q(url)}`, `-H 'Content-Type: application/json'`, `-H 'Accept: application/json, text/event-stream'`];
  if (legacy) {
    if (session) parts.push(`-H ${q(`MCP-Protocol-Version: ${protocolVersion || LEGACY_PROTOCOL}`)}`, `-H "Mcp-Session-Id: $SESSION_ID"`);
  } else {
    parts.push(`-H ${q(`MCP-Protocol-Version: ${MODERN_PROTOCOL}`)}`, `-H ${q(`Mcp-Method: ${method}`)}`);
  }
  for (const name of headerNames) parts.push(`-H ${q(`${name}: <value>`)}`);
  if (auth === 'token' && ctx.hasToken) parts.push(`-H "Authorization: Bearer $MCP_TOKEN"`);
  if (auth === 'foreign') parts.push(`-H "Authorization: Bearer $FOREIGN_TOKEN"`);
  if (auth === 'invalid') parts.push(`-H 'Authorization: Bearer mcpready.invalid.token'`);
  parts.push(...extra);
  const body = rawBody ?? (legacy && !session ? INIT_BODY : legacy ? JSON.stringify({ jsonrpc: '2.0', id: 2, method, params: {} }) : modernBody(method));
  parts.push(`--data ${q(body)}`);
  return parts.join(' \\\n  ');
}

// One or more MCP calls. Legacy servers need the initialize handshake first.
function calls(ctx, methods, auth = 'token') {
  if (ctx.mode !== 'legacy') return methods.map((method) => post(ctx, { method, auth }));
  return [
    '# 1. Start a session (legacy handshake) and note the Mcp-Session-Id response header',
    post(ctx, { method: 'initialize', auth }),
    `# 2. Send the request${methods.length > 1 ? 's' : ''} with that session id`,
    `SESSION_ID='<value of Mcp-Session-Id from step 1>'`,
    ...methods.map((method) => post(ctx, { method, auth, session: true })),
  ];
}

function call(ctx, method, auth = 'token') {
  return calls(ctx, [method], auth);
}

function firstGet(r) {
  for (const line of r.evidence || []) {
    const m = /^GET (\S+)/.exec(line);
    if (m) return m[1];
  }
  return null;
}

function steps(ctx, r) {
  const env = [];
  if (ctx.hasToken) env.push('export MCP_TOKEN=\'<an access token for a test account>\'');
  const withEnv = (cmds, needsToken = true) => [...(needsToken ? env : []), ...cmds];
  const id = r.id;
  if (id === 'MCP-T02') return [post(ctx, { method: ctx.mode === 'legacy' ? 'initialize' : 'server/discover', auth: 'none', show: '-s -D - -o /dev/null' }), '# Look for a Strict-Transport-Security header in the output'];
  if (['MCP-A01', 'MCP-A02', 'MCP-A03'].includes(id)) {
    return [post(ctx, { method: ctx.mode === 'legacy' ? 'initialize' : 'server/discover', auth: 'none' }), '# No credentials sent: expect HTTP 401 with a WWW-Authenticate: Bearer header if the server requires login'];
  }
  if (/^MCP-A(0[4-9]|1[0-2])$/.test(id) || id === 'MCP-O01') {
    const u = firstGet(r);
    return u ? [`curl -s ${q(u)}`] : [];
  }
  if (id === 'MCP-P03') return withEnv(call(ctx, 'mcpready/does-not-exist'));
  if (/^MCP-L(0[1-7]|09|10)$/.test(id)) return withEnv([...call(ctx, 'tools/list'), '# Read the tool definitions in the response']);
  if (id === 'MCP-S01' || id === 'MCP-S02') return withEnv([...calls(ctx, ['prompts/list', 'resources/list']), '# Inspect the prompt and resource definitions (and any listed resource content) in the responses']);
  if (id === 'MCP-S03') return withEnv([...calls(ctx, ['resources/list', 'resources/templates/list']), '# Inspect the advertised resource URIs and URI templates']);
  if (id === 'MCP-X01') return [post(ctx, { auth: 'invalid' }), '# Expect HTTP 401'];
  if (id === 'MCP-X02') return ['export FOREIGN_TOKEN=\'<a valid token issued for a different resource>\'', post(ctx, { auth: 'foreign' }), '# Expect HTTP 401'];
  if (id === 'MCP-X03') return withEnv([post(ctx, { extra: [`-H 'Origin: https://attacker.mcpready.invalid'`] }), '# Expect HTTP 403']);
  if (id === 'MCP-X04') return withEnv([post(ctx, { rawBody: '{"jsonrpc":"2.0","id":1,"method":' }), '# Expect a -32700 parse error with no stack trace or file paths']);
  return [];
}

// Adds r.reproduce (a list of shell lines) to every network result that ran.
export function addReproduceSteps(results, { url, mode, protocolVersion, token, headers = {} }) {
  if (!url) return;
  const ctx = { url, mode, protocolVersion, hasToken: Boolean(token), headerNames: Object.keys(headers) };
  for (const r of results) {
    if (r.status === 'skip') continue;
    const s = steps(ctx, r);
    if (s.length) r.reproduce = s;
  }
}
