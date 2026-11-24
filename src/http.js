// Small fetch wrapper: timeouts, no thrown errors, and JSON-RPC responses
// that may arrive as plain JSON or as a Server-Sent Events stream.

// Every host this process sent a request to. Reports list it, so the claim
// "contacts only the server you name" can be checked for each scan.
export const contactedHosts = new Set();

export async function httpRequest(url, { method = 'GET', headers = {}, body, timeoutMs = 10000, redirect = 'manual', expectId } = {}) {
  try { contactedHosts.add(new URL(url).host); } catch { /* invalid URL: fetch reports it */ }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { method, headers, body, signal: ctrl.signal, redirect });
    const contentType = res.headers.get('content-type') || '';
    let text = '';
    let messages = [];
    if (contentType.includes('text/event-stream') && res.body) {
      ({ text, messages } = await readSse(res.body, expectId, ctrl));
    } else {
      text = await res.text();
      messages = parseJsonMessages(text);
    }
    return { ok: true, status: res.status, headers: res.headers, contentType, text, messages };
  } catch (err) {
    const reason = err.name === 'AbortError' ? `timed out after ${timeoutMs} ms` : (err.cause?.code || err.cause?.message || err.message);
    return { ok: false, error: reason };
  } finally {
    clearTimeout(timer);
  }
}

export async function getJson(url, opts = {}) {
  const r = await httpRequest(url, { ...opts, redirect: 'follow', headers: { accept: 'application/json', ...(opts.headers || {}) } });
  if (!r.ok) return { ...r, json: null };
  let json = null;
  try { json = JSON.parse(r.text); } catch { /* not JSON */ }
  return { ...r, json };
}

function parseJsonMessages(text) {
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    return [];
  }
}

// Read an SSE stream until the JSON-RPC response with the expected id arrives.
async function readSse(stream, expectId, ctrl) {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let text = '';
  const messages = [];
  let done = false;
  while (!done) {
    const chunk = await reader.read();
    if (chunk.done) break;
    const piece = decoder.decode(chunk.value, { stream: true });
    text += piece;
    buffer += piece;
    let sep;
    while ((sep = buffer.search(/\r?\n\r?\n/)) !== -1) {
      const event = buffer.slice(0, sep);
      buffer = buffer.slice(buffer.slice(sep).match(/^\r?\n\r?\n/)[0].length + sep);
      if (/^event:\s*endpoint/m.test(event)) done = true; // legacy SSE transport announces its POST URL first
      const data = event.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).replace(/^ /, '')).join('\n');
      if (!data) continue;
      try {
        const msg = JSON.parse(data);
        messages.push(msg);
        if (expectId === undefined || msg.id === expectId) done = true;
      } catch { /* ignore non-JSON events */ }
    }
  }
  try { reader.cancel(); } catch { /* ignore */ }
  try { ctrl.abort(); } catch { /* ignore */ }
  return { text, messages };
}

// Parse `Bearer a="b", c="d"` into { scheme, params }.
export function parseWwwAuthenticate(header) {
  if (!header) return null;
  const m = header.match(/^\s*([A-Za-z]+)\s*(.*)$/s);
  if (!m) return null;
  const params = {};
  const re = /([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,\s]+))/g;
  let p;
  while ((p = re.exec(m[2])) !== null) params[p[1].toLowerCase()] = p[2] !== undefined ? p[2] : p[3];
  return { scheme: m[1], params };
}

export function isLocalhost(urlString) {
  try {
    const h = new URL(urlString).hostname;
    return h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]' || h.endsWith('.localhost');
  } catch {
    return false;
  }
}

// Canonical form per RFC 8707 / the MCP spec: lowercase scheme and host,
// no fragment, no trailing slash unless the path is only "/".
export function canonicalUri(urlString) {
  const u = new URL(urlString);
  u.hash = '';
  let path = u.pathname;
  if (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1);
  if (path === '/') path = '';
  return `${u.protocol.toLowerCase()}//${u.host.toLowerCase()}${path}${u.search}`;
}
