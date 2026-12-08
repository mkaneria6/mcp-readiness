// Minimal MCP client for scanning. It speaks the stateless 2026-07-28
// protocol first (server/discover + per-request _meta and headers) and
// falls back to the older initialize/session handshake.

import { spawn } from 'node:child_process';
import { httpRequest } from './http.js';
import { MODERN_PROTOCOL, LEGACY_PROTOCOL, TOOL_NAME, VERSION } from './version.js';

const CLIENT_INFO = { name: TOOL_NAME, version: VERSION };

function modernMeta() {
  return {
    'io.modelcontextprotocol/protocolVersion': MODERN_PROTOCOL,
    'io.modelcontextprotocol/clientInfo': CLIENT_INFO,
    'io.modelcontextprotocol/clientCapabilities': {},
  };
}

function pickServerInfo(result) {
  if (!result || typeof result !== 'object') return null;
  return result.serverInfo || result._meta?.['io.modelcontextprotocol/serverInfo'] || null;
}

function pickVersions(result) {
  if (!result || typeof result !== 'object') return [];
  const v = result.supportedVersions || result.protocolVersions || result.versions;
  return Array.isArray(v) ? v : [];
}

// ── HTTP (Streamable HTTP) ─────────────────────────────────────────────────
export class HttpMcpClient {
  constructor(url, { token, headers = {}, timeoutMs = 10000 } = {}) {
    this.url = url;
    this.token = token;
    this.extraHeaders = headers;
    this.timeoutMs = timeoutMs;
    this.mode = null; // 'modern' | 'legacy'
    this.protocolVersion = null;
    this.sessionId = null;
    this.serverInfo = null;
    this.nextId = 1;
  }

  headersFor(method, { name, token = this.token, modern = this.mode !== 'legacy', extra = {} } = {}) {
    const h = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...this.extraHeaders,
      ...extra,
    };
    if (token) h.authorization = `Bearer ${token}`;
    if (modern) {
      h['mcp-protocol-version'] = MODERN_PROTOCOL;
      h['mcp-method'] = method;
      if (name) h['mcp-name'] = name;
    } else {
      if (this.protocolVersion) h['mcp-protocol-version'] = this.protocolVersion;
      if (this.sessionId) h['mcp-session-id'] = this.sessionId;
    }
    return h;
  }

  async send(method, params = {}, opts = {}) {
    const modern = opts.modern ?? this.mode !== 'legacy';
    const id = opts.notification ? undefined : this.nextId++;
    const body = { jsonrpc: '2.0', method, params: modern ? { ...params, _meta: { ...(params._meta || {}), ...modernMeta() } } : params };
    if (id !== undefined) body.id = id;
    const res = await httpRequest(this.url, {
      method: 'POST',
      headers: this.headersFor(method, { ...opts, modern }),
      body: opts.rawBody ?? JSON.stringify(body),
      timeoutMs: this.timeoutMs,
      expectId: id,
    });
    const message = res.ok ? (res.messages.find((m) => m.id === id) || res.messages[0] || null) : null;
    return { ...res, id, message };
  }

  // Returns { connected, authRequired, response, error }
  async connect() {
    const discover = await this.send('server/discover', {}, { modern: true });
    if (!discover.ok) return { connected: false, error: discover.error, response: discover };
    if (discover.status === 401 || discover.status === 403) return { connected: false, authRequired: true, response: discover };
    if (discover.message?.result) {
      this.mode = 'modern';
      this.protocolVersion = MODERN_PROTOCOL;
      this.serverInfo = pickServerInfo(discover.message.result);
      this.supportedVersions = pickVersions(discover.message.result);
      return { connected: true, response: discover };
    }

    // Fall back to the pre-2026-07-28 handshake.
    const init = await this.send('initialize', {
      protocolVersion: LEGACY_PROTOCOL,
      capabilities: {},
      clientInfo: CLIENT_INFO,
    }, { modern: false });
    if (!init.ok) return { connected: false, error: init.error, response: init };
    if (init.status === 401 || init.status === 403) return { connected: false, authRequired: true, response: init };
    if (init.message?.result) {
      this.mode = 'legacy';
      this.protocolVersion = init.message.result.protocolVersion || LEGACY_PROTOCOL;
      this.serverInfo = init.message.result.serverInfo || null;
      this.sessionId = init.headers.get('mcp-session-id');
      await this.send('notifications/initialized', {}, { modern: false, notification: true });
      return { connected: true, response: init };
    }
    const detail = init.message?.error?.message || discover.message?.error?.message || `HTTP ${init.status}`;
    return { connected: false, error: `server did not answer server/discover or initialize (${detail})`, response: init };
  }

  async close() {
    if (this.mode === 'legacy' && this.sessionId) {
      await httpRequest(this.url, { method: 'DELETE', headers: this.headersFor('', { modern: false }), timeoutMs: 3000 });
    }
  }
}

// ── stdio ──────────────────────────────────────────────────────────────────
export class StdioMcpClient {
  constructor(command, { timeoutMs = 10000, env = {} } = {}) {
    this.command = command;
    this.timeoutMs = timeoutMs;
    this.env = env;
    this.mode = null;
    this.protocolVersion = null;
    this.serverInfo = null;
    this.nextId = 1;
    this.pending = new Map();
    this.stderr = '';
    this.exited = false;
  }

  start() {
    const env = { ...process.env, ...this.env };
    this.proc = typeof this.command === 'object'
      ? spawn(this.command.command, this.command.args || [], { shell: false, stdio: ['pipe', 'pipe', 'pipe'], env })
      : spawn(this.command, { shell: true, stdio: ['pipe', 'pipe', 'pipe'], env });
    let buf = '';
    this.proc.stdout.on('data', (d) => {
      buf += d.toString('utf8');
      let nl;
      while ((nl = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }
        if (msg.id !== undefined && this.pending.has(msg.id)) {
          this.pending.get(msg.id)(msg);
          this.pending.delete(msg.id);
        }
      }
    });
    this.proc.stderr.on('data', (d) => { this.stderr = (this.stderr + d.toString('utf8')).slice(-4000); });
    this.proc.on('exit', () => {
      this.exited = true;
      for (const resolve of this.pending.values()) resolve(null);
      this.pending.clear();
    });
    this.proc.on('error', (e) => { this.spawnError = e.message; });
  }

  send(method, params = {}, { modern = this.mode !== 'legacy', notification = false, rawLine } = {}) {
    if (this.exited) return Promise.resolve({ ok: false, error: 'server process exited', message: null });
    const id = notification ? undefined : this.nextId++;
    const body = { jsonrpc: '2.0', method, params: modern ? { ...params, _meta: { ...(params._meta || {}), ...modernMeta() } } : params };
    if (id !== undefined) body.id = id;
    this.proc.stdin.write((rawLine ?? JSON.stringify(body)) + '\n');
    if (notification) return Promise.resolve({ ok: true, message: null });
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolve({ ok: false, error: `timed out after ${this.timeoutMs} ms`, message: null, id });
      }, this.timeoutMs);
      this.pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg ? { ok: true, message: msg, id } : { ok: false, error: 'server process exited', message: null, id });
      });
    });
  }

  async connect() {
    this.start();
    const discover = await this.send('server/discover', {}, { modern: true });
    if (discover.message?.result) {
      this.mode = 'modern';
      this.protocolVersion = MODERN_PROTOCOL;
      this.serverInfo = pickServerInfo(discover.message.result);
      this.supportedVersions = pickVersions(discover.message.result);
      return { connected: true, response: discover };
    }
    if (this.exited) return { connected: false, error: `server process exited. ${this.spawnError || this.stderr.trim().slice(-300)}` };
    const init = await this.send('initialize', { protocolVersion: LEGACY_PROTOCOL, capabilities: {}, clientInfo: CLIENT_INFO }, { modern: false });
    if (init.message?.result) {
      this.mode = 'legacy';
      this.protocolVersion = init.message.result.protocolVersion || LEGACY_PROTOCOL;
      this.serverInfo = init.message.result.serverInfo || null;
      await this.send('notifications/initialized', {}, { modern: false, notification: true });
      return { connected: true, response: init };
    }
    return { connected: false, error: init.error || init.message?.error?.message || 'server did not answer server/discover or initialize' };
  }

  async close() {
    if (this.proc && !this.exited) {
      this.proc.stdin.end();
      this.proc.kill();
    }
  }
}

// Listing and reading shared by both transports. A server that does not
// offer a feature answers -32601 (method not found): that is "not offered",
// not an error.
const NOT_OFFERED = new Set([-32601]);

async function listAll(client, method, key) {
  const items = [];
  let cursor;
  for (let page = 0; page < 25; page++) {
    const r = await client.send(method, cursor ? { cursor } : {});
    if (!r.ok) return { [key]: items, error: r.error };
    if (r.status === 401 || r.status === 403) return { [key]: items, error: `${method} requires authorization (HTTP ${r.status})`, authRequired: true, response: r };
    if (r.message?.error) {
      const e = r.message.error;
      return { [key]: items, error: e.message || `${method} returned an error`, rpcError: e, notOffered: NOT_OFFERED.has(e.code) || /not (found|supported)|unknown method/i.test(String(e.message || '')) };
    }
    const result = r.message?.result;
    if (!result) return { [key]: items, error: `${method} returned no result${r.status ? ` (HTTP ${r.status})` : ''}` };
    if (Array.isArray(result[key])) items.push(...result[key]);
    cursor = result.nextCursor;
    if (!cursor) break;
  }
  return { [key]: items };
}

const Listing = {
  listTools() { return listAll(this, 'tools/list', 'tools'); },
  listPrompts() { return listAll(this, 'prompts/list', 'prompts'); },
  listResources() { return listAll(this, 'resources/list', 'resources'); },
  listResourceTemplates() { return listAll(this, 'resources/templates/list', 'resourceTemplates'); },
  async readResource(uri) {
    const r = await this.send('resources/read', { uri }, { name: uri });
    if (!r.ok) return { error: r.error };
    if (r.message?.error) return { error: r.message.error.message || 'resources/read returned an error' };
    return { contents: Array.isArray(r.message?.result?.contents) ? r.message.result.contents : [] };
  },
  async getPrompt(name) {
    const r = await this.send('prompts/get', { name, arguments: {} }, { name });
    if (!r.ok) return { error: r.error };
    if (r.message?.error) return { error: r.message.error.message || 'prompts/get returned an error' };
    return { messages: Array.isArray(r.message?.result?.messages) ? r.message.result.messages : [], description: r.message?.result?.description };
  },
};
Object.assign(HttpMcpClient.prototype, Listing);
Object.assign(StdioMcpClient.prototype, Listing);
