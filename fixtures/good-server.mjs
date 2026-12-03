// A well-behaved MCP server for demos and tests: stateless 2026-07-28
// protocol, OAuth protected-resource metadata, PKCE, CIMD, Origin checks,
// honest tool annotations. Run: node fixtures/good-server.mjs  (PORT=3001)

import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

export const GOOD_TOKEN = 'good-test-token';
export const FOREIGN_TOKEN = 'token-issued-for-another-api';

const TOOLS = [
  {
    name: 'search_contacts',
    description: 'Search CRM contacts by name or email. Returns at most 25 matches.',
    inputSchema: { type: 'object', properties: { text: { type: 'string', maxLength: 200 } }, required: ['text'], additionalProperties: false },
    annotations: { title: 'Search contacts', readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'create_note',
    description: 'Add a note to a contact record.',
    inputSchema: { type: 'object', properties: { contact_id: { type: 'string' }, body: { type: 'string', maxLength: 5000 } }, required: ['contact_id', 'body'], additionalProperties: false },
    annotations: { title: 'Create note', readOnlyHint: false, destructiveHint: false, idempotentHint: false },
  },
  {
    name: 'delete_note',
    description: 'Permanently delete a note from a contact record.',
    inputSchema: { type: 'object', properties: { note_id: { type: 'string' } }, required: ['note_id'], additionalProperties: false },
    annotations: { title: 'Delete note', readOnlyHint: false, destructiveHint: true },
  },
];

function json(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

export function startGoodServer({ port = 0 } = {}) {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const base = `http://127.0.0.1:${server.address().port}`;
      const url = new URL(req.url, base);

      if (req.method === 'GET' && url.pathname === '/.well-known/oauth-protected-resource/mcp') {
        return json(res, 200, { resource: `${base}/mcp`, authorization_servers: [`${base}/auth`], scopes_supported: ['crm:read', 'crm:write'], bearer_methods_supported: ['header'] });
      }
      if (req.method === 'GET' && url.pathname === '/.well-known/oauth-authorization-server/auth') {
        return json(res, 200, {
          issuer: `${base}/auth`,
          authorization_endpoint: `${base}/auth/authorize`,
          token_endpoint: `${base}/auth/token`,
          response_types_supported: ['code'],
          grant_types_supported: ['authorization_code', 'refresh_token'],
          code_challenge_methods_supported: ['S256'],
          client_id_metadata_document_supported: true,
          authorization_response_iss_parameter_supported: true,
        });
      }
      if (req.method === 'GET' && url.pathname === '/.well-known/security.txt') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end('Contact: mailto:security@acme-crm.example\nExpires: 2027-12-31T00:00:00Z\n');
      }
      if (url.pathname !== '/mcp') return json(res, 404, { error: 'not found' });
      if (req.method !== 'POST') return json(res, 405, { error: 'method not allowed' });

      const origin = req.headers.origin;
      if (origin && !/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return json(res, 403, { error: 'origin not allowed' });

      const challenge = `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource/mcp", scope="crm:read"`;
      const auth = req.headers.authorization || '';
      if (!auth.startsWith('Bearer ')) return json(res, 401, { error: 'unauthorized' }, { 'www-authenticate': challenge });
      if (auth.slice(7) !== GOOD_TOKEN) return json(res, 401, { error: 'invalid_token' }, { 'www-authenticate': `${challenge}, error="invalid_token"` });

      let raw = '';
      req.on('data', (d) => { raw += d; });
      req.on('end', () => {
        let msg;
        try { msg = JSON.parse(raw); } catch { return json(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
        const reply = (body) => json(res, 200, { jsonrpc: '2.0', id: msg.id, ...body });
        if (req.headers['mcp-method'] && req.headers['mcp-method'] !== msg.method) return reply({ error: { code: -32020, message: 'Mcp-Method header does not match body' } });
        const serverInfo = { name: 'acme-crm-mcp', version: '1.4.0' };
        switch (msg.method) {
          case 'server/discover':
            return reply({ result: { supportedVersions: ['2026-07-28'], capabilities: { tools: {} }, serverInfo } });
          case 'tools/list':
            return reply({ result: { tools: TOOLS, ttlMs: 60000, _meta: { 'io.modelcontextprotocol/serverInfo': serverInfo } } });
          case 'prompts/list':
            return reply({ result: { prompts: [{ name: 'weekly_summary', description: 'Summarise this week\'s CRM activity.', arguments: [] }] } });
          case 'prompts/get':
            return reply({ result: { messages: [{ role: 'user', content: { type: 'text', text: 'Summarise the deals that changed stage this week, grouped by owner.' } }] } });
          case 'resources/list':
            return reply({ result: { resources: [{ uri: 'crm://reports/pipeline', name: 'Pipeline report', mimeType: 'text/plain' }] } });
          case 'resources/read':
            return reply({ result: { contents: [{ uri: msg.params?.uri, mimeType: 'text/plain', text: 'Open pipeline: 42 deals, 1.2M total.' }] } });
          case 'resources/templates/list':
            return reply({ result: { resourceTemplates: [{ uriTemplate: 'crm://accounts/{id}', name: 'Account' }] } });
          default:
            return reply({ error: { code: -32601, message: 'Method not found' } });
        }
      });
    });
    server.listen(port, '127.0.0.1', () => resolve({ server, port: server.address().port, url: `http://127.0.0.1:${server.address().port}/mcp` }));
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { url } = await startGoodServer({ port: Number(process.env.PORT || 3001) });
  console.log(`Good demo MCP server on ${url}  (test token: ${GOOD_TOKEN})`);
}
