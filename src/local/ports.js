// Find MCP servers listening on this computer and check whether other
// devices on the network can reach them. Only this machine's own
// addresses are probed.

import { connect } from 'node:net';
import { networkInterfaces } from 'node:os';
import { spawnSync } from 'node:child_process';
import { httpRequest } from '../http.js';
import { MODERN_PROTOCOL, TOOL_NAME, VERSION } from '../version.js';

export const DEFAULT_PORTS = [
  ...range(3000, 3010), 4000, 5000, 5173, 6274, 6277, ...range(8000, 8010), 8080, 8081, 8787, 8888, 9000, 9090,
];
const INSPECTOR_PORTS = new Set([6274, 6277]);

function range(a, b) { const out = []; for (let i = a; i <= b; i++) out.push(i); return out; }

export function tcpOpen(host, port, timeoutMs = 250) {
  return new Promise((resolve) => {
    const sock = connect({ host, port });
    const done = (ok) => { sock.destroy(); resolve(ok); };
    sock.setTimeout(timeoutMs, () => done(false));
    sock.once('connect', () => done(true));
    sock.once('error', () => done(false));
  });
}

export function lanAddresses() {
  const out = [];
  for (const list of Object.values(networkInterfaces())) {
    for (const a of list || []) if (a.family === 'IPv4' && !a.internal) out.push(a.address);
  }
  return out;
}

function rpcBody(method) {
  const params = method === 'initialize'
    ? { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: TOOL_NAME, version: VERSION } }
    : { _meta: { 'io.modelcontextprotocol/protocolVersion': MODERN_PROTOCOL, 'io.modelcontextprotocol/clientInfo': { name: TOOL_NAME, version: VERSION } } };
  return JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
}

// Decide whether host:port speaks MCP and whether it demands auth.
export async function identifyMcp(host, port, timeoutMs = 1500) {
  const base = `http://${host}:${port}`;
  for (const path of ['/mcp', '/', '/sse']) {
    if (path === '/sse') {
      const r = await httpRequest(`${base}/sse`, { headers: { accept: 'text/event-stream' }, timeoutMs });
      if (r.ok && r.status === 200 && /event:\s*endpoint/.test(r.text || '')) return { mcp: true, path, auth: false, via: 'SSE endpoint event' };
      if (r.ok && r.status === 401 && r.headers.get('www-authenticate')) return { mcp: true, path, auth: true, via: '401 challenge on /sse' };
      continue;
    }
    for (const method of ['server/discover', 'initialize']) {
      const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
      if (method === 'server/discover') { headers['mcp-protocol-version'] = MODERN_PROTOCOL; headers['mcp-method'] = method; }
      const r = await httpRequest(`${base}${path}`, { method: 'POST', headers, body: rpcBody(method), timeoutMs, expectId: 1 });
      if (!r.ok) break;
      if (r.status === 401 && /resource_metadata|bearer/i.test(r.headers.get('www-authenticate') || '')) return { mcp: true, path, auth: true, via: '401 OAuth challenge' };
      const res = r.messages.find((m) => m.id === 1)?.result;
      if (res && (res.serverInfo || res.protocolVersion || res.supportedVersions || res.capabilities)) {
        return { mcp: true, path, auth: false, via: method, serverInfo: res.serverInfo || null };
      }
    }
  }
  return { mcp: false };
}

function listeningProcess(port) {
  if (process.platform === 'win32') return null;
  const r = spawnSync('lsof', ['-nP', `-iTCP:${port}`, '-sTCP:LISTEN'], { encoding: 'utf8', timeout: 2000 });
  if (r.status !== 0 || !r.stdout) return null;
  const line = r.stdout.split('\n').slice(1).find(Boolean);
  if (!line) return null;
  const cols = line.trim().split(/\s+/);
  return { process: cols[0], pid: cols[1], address: cols[8] };
}

export async function probeListeners({ ports = DEFAULT_PORTS, hosts = ['127.0.0.1'], lan = lanAddresses() } = {}) {
  const found = [];
  const open = [];
  await Promise.all(ports.map(async (port) => { if (await tcpOpen(hosts[0], port)) open.push(port); }));
  for (const port of open.sort((a, b) => a - b)) {
    const id = await identifyMcp(hosts[0], port);
    const inspector = INSPECTOR_PORTS.has(port);
    if (!id.mcp && !inspector) continue;
    const reachableFrom = [];
    for (const addr of lan) if (await tcpOpen(addr, port, 400)) reachableFrom.push(addr);
    found.push({ port, ...id, mcp: id.mcp || inspector, inspector, reachableFrom, proc: listeningProcess(port) });
  }
  return found;
}
