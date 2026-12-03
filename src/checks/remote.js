// Passive checks against a remote MCP endpoint: transport, OAuth discovery
// and operations. Nothing here sends attack traffic; it only reads what any
// MCP client would read while connecting.

import { getJson, httpRequest, parseWwwAuthenticate, isLocalhost, canonicalUri } from '../http.js';

export function checkTransport(ctx, url, firstResponse) {
  const u = new URL(url);
  if (u.protocol === 'https:') {
    ctx.results.add('MCP-T01', 'pass', 'Endpoint uses HTTPS.', { evidence: [`Endpoint: ${url}`] });
  } else if (isLocalhost(url)) {
    ctx.results.add('MCP-T01', 'info', 'Plain HTTP on localhost: fine for development, but production must use HTTPS.', { evidence: [`Endpoint: ${url}`] });
  } else {
    ctx.results.add('MCP-T01', 'fail', `Endpoint uses ${u.protocol.replace(':', '').toUpperCase()} on a non-local host. Tokens and data travel in clear text.`, { evidence: [`Endpoint: ${url}`] });
  }

  if (u.protocol === 'https:' && firstResponse?.ok) {
    const hsts = firstResponse.headers.get('strict-transport-security');
    if (hsts) ctx.results.add('MCP-T02', 'pass', `Strict-Transport-Security: ${hsts}`, { evidence: [`Response header Strict-Transport-Security: ${hsts}`] });
    else ctx.results.add('MCP-T02', 'warn', 'No Strict-Transport-Security header on the MCP endpoint.', { evidence: [`POST ${url} → HTTP ${firstResponse.status}; Strict-Transport-Security header absent`] });
  } else {
    ctx.results.add('MCP-T02', 'skip', 'Only applies to HTTPS endpoints.');
  }
}

// Called with the response to the first unauthenticated request.
export async function checkAuthorization(ctx, url, connectResult, toolsSeen) {
  const res = connectResult.response;
  const authRequired = Boolean(connectResult.authRequired);
  const wwwAuth = res?.headers?.get?.('www-authenticate');
  const probeEv = [
    `POST ${url} (MCP request, no credentials) → HTTP ${res?.status ?? 'no response'}`,
    ...(authRequired ? [`WWW-Authenticate: ${wwwAuth || '(absent)'}`] : connectResult.connected ? ['Server answered the MCP request without credentials'] : []),
  ];
  ctx.authRequired = authRequired;

  if (!authRequired) {
    if (connectResult.connected) {
      const WRITE = /\b(create|add|insert|update|edit|modify|set|write|save|upload|send|post|publish|delete|remove|drop|destroy|purge|cancel|archive|move|rename|transfer|pay|charge|refund|deploy|execute|exec|run|invite|assign|approve|merge|revoke)\b/i;
      const human = (n = '') => String(n).replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_.-]+/g, ' ');
      const writes = (toolsSeen || []).filter((t) => t.annotations?.readOnlyHint === false || t.annotations?.destructiveHint === true
        || (t.annotations?.readOnlyHint !== true && WRITE.test(human(t.name))));
      const unknown = (toolsSeen || []).filter((t) => !writes.includes(t) && t.annotations?.readOnlyHint !== true);
      if (writes.length) {
        ctx.results.add('MCP-A01', 'fail', `Server accepts requests with no credentials and exposes ${writes.length} tool(s) that can change data.`,
          { evidence: probeEv, details: writes.slice(0, 10).map((t) => t.name) });
      } else if (unknown.length) {
        ctx.results.add('MCP-A01', 'warn', `Server accepts requests with no credentials. ${unknown.length} tool(s) are not labelled read-only, so a reviewer cannot confirm nothing changes. Fine for a public read-only server once labelled.`,
          { evidence: probeEv, details: unknown.slice(0, 10).map((t) => t.name) });
      } else {
        ctx.results.add('MCP-A01', 'warn', 'Server accepts requests with no credentials. Fine for a public read-only server; otherwise require OAuth.', { evidence: probeEv });
      }
    }
    // Still look for metadata: some servers allow anonymous discovery but publish PRM.
    const prm = await discoverPrm(ctx, url, null);
    if (prm) await checkPrmAndAs(ctx, url, prm);
    else skipAuthChecks(ctx, 'Server does not use OAuth (no 401 challenge and no Protected Resource Metadata found).');
    return;
  }

  ctx.results.add('MCP-A01', 'pass', `Unauthenticated request was refused with HTTP ${res.status}.`, { evidence: probeEv });

  const header = res.headers.get('www-authenticate');
  const challenge = parseWwwAuthenticate(header);
  if (res.status === 401 && challenge && /^bearer$/i.test(challenge.scheme) && challenge.params.resource_metadata) {
    ctx.results.add('MCP-A02', 'pass', `Challenge points to ${challenge.params.resource_metadata}`, { evidence: probeEv });
  } else if (res.status === 401 && challenge && /^bearer$/i.test(challenge.scheme)) {
    ctx.results.add('MCP-A02', 'warn', 'Bearer challenge has no resource_metadata parameter; clients must fall back to well-known discovery.', { evidence: probeEv });
  } else if (res.status === 401) {
    ctx.results.add('MCP-A02', 'fail', header ? `WWW-Authenticate is not a Bearer challenge: "${header.slice(0, 120)}"` : '401 response has no WWW-Authenticate header.', { evidence: probeEv });
  } else {
    ctx.results.add('MCP-A02', 'fail', `Server answered HTTP ${res.status} instead of 401 to a request without credentials.`, { evidence: probeEv });
  }

  if (challenge?.params.scope) ctx.results.add('MCP-A03', 'pass', `Challenge requests scope "${challenge.params.scope}".`, { evidence: probeEv });
  else ctx.results.add('MCP-A03', 'warn', 'Challenge does not name the required scope.', { evidence: probeEv });

  const prm = await discoverPrm(ctx, url, challenge?.params.resource_metadata);
  if (!prm) {
    ctx.results.add('MCP-A04', 'fail', 'No Protected Resource Metadata found at the challenge URL or the well-known locations.', { evidence: ctx.trace.filter((t) => t.includes('oauth-protected-resource')) });
    for (const id of ['MCP-A05', 'MCP-A06', 'MCP-A07', 'MCP-A08', 'MCP-A09', 'MCP-A10', 'MCP-A11', 'MCP-A12']) {
      ctx.results.add(id, 'skip', 'Needs Protected Resource Metadata.');
    }
    return;
  }
  await checkPrmAndAs(ctx, url, prm);
}

function skipAuthChecks(ctx, why) {
  for (const id of ['MCP-A02', 'MCP-A03', 'MCP-A04', 'MCP-A05', 'MCP-A06', 'MCP-A07', 'MCP-A08', 'MCP-A09', 'MCP-A10', 'MCP-A11', 'MCP-A12']) {
    ctx.results.add(id, 'skip', why);
  }
}

// RFC 9728 discovery: the challenge URL first, then path-aware well-known,
// then the root well-known location.
async function discoverPrm(ctx, url, challengeUrl) {
  const u = new URL(url);
  const candidates = [];
  if (challengeUrl) candidates.push({ url: challengeUrl, via: 'challenge' });
  const path = u.pathname === '/' ? '' : u.pathname.replace(/\/$/, '');
  if (path) candidates.push({ url: `${u.origin}/.well-known/oauth-protected-resource${path}`, via: 'well-known (path)' });
  candidates.push({ url: `${u.origin}/.well-known/oauth-protected-resource`, via: 'well-known (root)' });

  for (const c of candidates) {
    const r = await getJson(c.url, { timeoutMs: ctx.options.timeoutMs });
    ctx.trace.push(`GET ${c.url} → ${r.ok ? r.status : r.error}`);
    if (r.ok && r.status === 200 && r.json && typeof r.json === 'object') return { ...c, doc: r.json };
  }
  return null;
}

async function checkPrmAndAs(ctx, url, prm) {
  const doc = prm.doc;
  const prmEv = [
    `GET ${prm.url} → HTTP 200 (found via ${prm.via})`,
    `resource: ${JSON.stringify(doc.resource ?? null)}`,
    `authorization_servers: ${JSON.stringify(doc.authorization_servers ?? null)}`,
    `scopes_supported: ${JSON.stringify(doc.scopes_supported ?? null)}`,
  ];
  const servers = Array.isArray(doc.authorization_servers) ? doc.authorization_servers : [];
  if (doc.resource && servers.length) {
    ctx.results.add('MCP-A04', 'pass', `Found via ${prm.via}: ${prm.url}`, { evidence: prmEv });
  } else {
    const missing = [!doc.resource && '`resource`', !servers.length && '`authorization_servers`'].filter(Boolean).join(' and ');
    ctx.results.add('MCP-A04', 'fail', `Metadata at ${prm.url} is missing ${missing}.`, { evidence: prmEv });
  }

  // A05: audience binding
  if (doc.resource) {
    let res;
    try { res = canonicalUri(doc.resource); } catch { res = null; }
    const endpoint = canonicalUri(url);
    const origin = canonicalUri(new URL(url).origin);
    const derived = derivedResourceFromWellKnown(prm.url);
    if (!res) ctx.results.add('MCP-A05', 'fail', `\`resource\` is not a valid absolute URI: ${doc.resource}`, { evidence: prmEv });
    else if (res === endpoint || (derived && res === derived)) ctx.results.add('MCP-A05', 'pass', `resource = ${doc.resource}`, { evidence: prmEv });
    else if (res === origin) ctx.results.add('MCP-A05', 'warn', `resource is the bare origin (${doc.resource}) but the endpoint is ${url}. Strict RFC 9728 clients will reject the mismatch.`, { evidence: prmEv });
    else if (new URL(doc.resource).host.toLowerCase() !== new URL(url).host.toLowerCase()) ctx.results.add('MCP-A05', 'fail', `resource (${doc.resource}) names a different host than the endpoint (${url}).`, { evidence: prmEv });
    else ctx.results.add('MCP-A05', 'warn', `resource (${doc.resource}) does not match the endpoint (${url}).`, { evidence: prmEv });
  } else {
    ctx.results.add('MCP-A05', 'skip', 'Metadata has no resource field.');
  }

  const scopes = Array.isArray(doc.scopes_supported) ? doc.scopes_supported : [];
  if (scopes.includes('offline_access')) ctx.results.add('MCP-A06', 'warn', 'scopes_supported includes offline_access.', { evidence: prmEv });
  else ctx.results.add('MCP-A06', 'pass', scopes.length ? `scopes_supported: ${scopes.join(', ')}` : 'No scopes_supported listed.', { evidence: prmEv });

  if (!servers.length) {
    for (const id of ['MCP-A07', 'MCP-A08', 'MCP-A09', 'MCP-A10', 'MCP-A11', 'MCP-A12']) ctx.results.add(id, 'skip', 'No authorization server listed.');
    return;
  }

  const issuer = servers[0];
  const as = await discoverAs(ctx, issuer);
  if (!as) {
    ctx.results.add('MCP-A07', 'fail', `No RFC 8414 or OpenID Connect metadata found for ${issuer}.`, { evidence: ctx.trace.filter((t) => /oauth-authorization-server|openid-configuration/.test(t)) });
    for (const id of ['MCP-A08', 'MCP-A09', 'MCP-A10', 'MCP-A11', 'MCP-A12']) ctx.results.add(id, 'skip', 'Needs authorization server metadata.');
    return;
  }
  const m = as.doc;
  const asEv = [
    `GET ${as.url} → HTTP 200`,
    ...['issuer', 'authorization_endpoint', 'token_endpoint', 'code_challenge_methods_supported', 'client_id_metadata_document_supported', 'registration_endpoint', 'authorization_response_iss_parameter_supported']
      .map((k) => `${k}: ${JSON.stringify(m[k] ?? null)}`),
  ];
  ctx.results.add('MCP-A07', 'pass', `${as.kind} metadata at ${as.url}`, { evidence: asEv });

  const pkce = Array.isArray(m.code_challenge_methods_supported) ? m.code_challenge_methods_supported : null;
  if (pkce?.includes('S256')) ctx.results.add('MCP-A08', 'pass', `code_challenge_methods_supported: ${pkce.join(', ')}`, { evidence: asEv });
  else if (pkce) ctx.results.add('MCP-A08', 'fail', `S256 is not listed (found: ${pkce.join(', ') || 'none'}).`, { evidence: asEv });
  else ctx.results.add('MCP-A08', 'fail', 'code_challenge_methods_supported is absent, so MCP clients must refuse to connect.', { evidence: asEv });

  if (m.client_id_metadata_document_supported === true) ctx.results.add('MCP-A09', 'pass', 'Client ID Metadata Documents supported.', { evidence: asEv });
  else if (m.registration_endpoint) ctx.results.add('MCP-A09', 'warn', 'Only Dynamic Client Registration is offered, which 2026-07-28 deprecates.', { evidence: asEv });
  else ctx.results.add('MCP-A09', 'warn', 'Neither CIMD nor DCR is advertised; only pre-registered clients can connect.', { evidence: asEv });

  if (m.authorization_response_iss_parameter_supported === true) ctx.results.add('MCP-A10', 'pass', 'authorization_response_iss_parameter_supported: true', { evidence: asEv });
  else ctx.results.add('MCP-A10', 'warn', 'Authorization server does not advertise RFC 9207 issuer identification.', { evidence: asEv });

  const endpoints = { issuer: m.issuer, authorization_endpoint: m.authorization_endpoint, token_endpoint: m.token_endpoint };
  const insecure = Object.entries(endpoints).filter(([, v]) => typeof v === 'string' && !v.startsWith('https://') && !isLocalhost(v));
  const localEp = Object.values(endpoints).some((v) => typeof v === 'string' && !v.startsWith('https://') && isLocalhost(v));
  const missing = Object.entries(endpoints).filter(([, v]) => !v).map(([k]) => k);
  if (insecure.length) ctx.results.add('MCP-A11', 'fail', `Not HTTPS: ${insecure.map(([k, v]) => `${k}=${v}`).join(', ')}`, { evidence: asEv });
  else if (missing.length) ctx.results.add('MCP-A11', 'warn', `Metadata is missing ${missing.join(', ')}.`, { evidence: asEv });
  else ctx.results.add('MCP-A11', 'pass', localEp ? 'Issuer, authorization and token endpoints use HTTPS (or localhost for testing).' : 'Issuer, authorization and token endpoints use HTTPS.', { evidence: asEv });

  if (m.issuer && stripSlash(m.issuer) === stripSlash(issuer)) ctx.results.add('MCP-A12', 'pass', `issuer = ${m.issuer}`, { evidence: asEv });
  else ctx.results.add('MCP-A12', 'fail', `Metadata issuer (${m.issuer || 'missing'}) differs from the advertised authorization server (${issuer}).`, { evidence: asEv });
}

function stripSlash(s) {
  return String(s).replace(/\/+$/, '');
}

function derivedResourceFromWellKnown(prmUrl) {
  try {
    const u = new URL(prmUrl);
    const marker = '/.well-known/oauth-protected-resource';
    if (!u.pathname.startsWith(marker)) return null;
    return canonicalUri(u.origin + (u.pathname.slice(marker.length) || '/'));
  } catch {
    return null;
  }
}

// MCP authorization server discovery order: RFC 8414 with path insertion,
// OIDC with path insertion, OIDC with path appending.
async function discoverAs(ctx, issuer) {
  let u;
  try { u = new URL(issuer); } catch { return null; }
  const path = u.pathname === '/' ? '' : u.pathname.replace(/\/$/, '');
  const candidates = path
    ? [
      { url: `${u.origin}/.well-known/oauth-authorization-server${path}`, kind: 'RFC 8414' },
      { url: `${u.origin}/.well-known/openid-configuration${path}`, kind: 'OpenID Connect' },
      { url: `${u.origin}${path}/.well-known/openid-configuration`, kind: 'OpenID Connect' },
    ]
    : [
      { url: `${u.origin}/.well-known/oauth-authorization-server`, kind: 'RFC 8414' },
      { url: `${u.origin}/.well-known/openid-configuration`, kind: 'OpenID Connect' },
    ];
  for (const c of candidates) {
    const r = await getJson(c.url, { timeoutMs: ctx.options.timeoutMs });
    ctx.trace.push(`GET ${c.url} → ${r.ok ? r.status : r.error}`);
    if (r.ok && r.status === 200 && r.json && typeof r.json === 'object') return { ...c, doc: r.json };
  }
  return null;
}

export async function checkSecurityTxt(ctx, url) {
  const origin = new URL(url).origin;
  const r = await httpRequest(`${origin}/.well-known/security.txt`, { timeoutMs: ctx.options.timeoutMs, redirect: 'follow' });
  ctx.trace.push(`GET ${origin}/.well-known/security.txt → ${r.ok ? r.status : r.error}`);
  if (r.ok && r.status === 200 && /^\s*contact\s*:/im.test(r.text)) {
    const contact = r.text.match(/^\s*contact\s*:\s*(.+)$/im)[1].trim();
    ctx.results.add('MCP-O01', 'pass', `Contact: ${contact}`, { evidence: [`GET ${origin}/.well-known/security.txt → HTTP 200`, `Contact: ${contact}`] });
  } else {
    ctx.results.add('MCP-O01', 'warn', `No security.txt with a Contact line at ${origin}/.well-known/security.txt.`, { evidence: [`GET ${origin}/.well-known/security.txt → ${r.ok ? `HTTP ${r.status}` : r.error}`] });
  }
}
