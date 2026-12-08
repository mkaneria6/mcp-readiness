// Protocol and tool-definition checks. These run on whatever tools/list
// returns, over HTTP or stdio.

import { MODERN_PROTOCOL } from '../version.js';

export function checkProtocol(ctx, client) {
  const hs = client.mode === 'modern'
    ? [`server/discover answered with protocol ${MODERN_PROTOCOL}${client.supportedVersions?.length ? `; supportedVersions: ${JSON.stringify(client.supportedVersions)}` : ''}`]
    : [`server/discover not answered; initialize negotiated protocolVersion ${JSON.stringify(client.protocolVersion)}`];
  if (client.mode === 'modern') {
    ctx.results.add('MCP-P01', 'pass', `Speaks ${MODERN_PROTOCOL} (stateless; answered server/discover).`, { evidence: hs });
  } else {
    ctx.results.add('MCP-P01', 'warn', `Speaks ${client.protocolVersion || 'an older revision'} via the initialize handshake. 2026-07-28 removed initialize and sessions, so updated clients cannot connect.`, { evidence: hs });
  }
  const info = client.serverInfo;
  const ev = [`serverInfo: ${JSON.stringify(info ?? null)}`];
  if (info?.name && info?.version) ctx.results.add('MCP-P02', 'pass', `${info.name} ${info.version}`, { evidence: ev });
  else if (info?.name) ctx.results.add('MCP-P02', 'warn', `serverInfo has a name (${info.name}) but no version.`, { evidence: ev });
  else ctx.results.add('MCP-P02', 'warn', 'Server does not return serverInfo.', { evidence: ev });
}

export async function checkUnknownMethod(ctx, client) {
  const r = await client.send('mcpready/does-not-exist', {});
  const err = r.message?.error;
  const leak = findLeak(JSON.stringify(r.message ?? r.text ?? ''));
  const evP = [`Called JSON-RPC method "mcpready/does-not-exist" → ${r.ok ? (err ? `error code ${err.code}: ${String(err.message || '').slice(0, 120).replace(/\s+/g, ' ')}` : 'no error object') : r.error}`];
  if (!r.ok) ctx.results.add('MCP-P03', 'warn', `No response to an unknown method (${r.error}).`, { evidence: evP });
  else if (leak) ctx.results.add('MCP-P03', 'fail', `Error response leaks internals: ${leak}`, { evidence: evP });
  else if (err?.code === -32601) ctx.results.add('MCP-P03', 'pass', 'Returned -32601 method not found.', { evidence: evP });
  else if (err) ctx.results.add('MCP-P03', 'warn', `Returned error code ${err.code} instead of -32601.`, { evidence: evP });
  else ctx.results.add('MCP-P03', 'warn', 'Unknown method did not return a JSON-RPC error.', { evidence: evP });
}

// ── Tool definitions ──────────────────────────────────────────────────────
const NAME_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const WRITE_VERBS = /\b(create|add|insert|update|edit|modify|set|write|save|upload|send|post|publish|delete|remove|drop|destroy|purge|cancel|archive|move|rename|transfer|pay|charge|refund|deploy|execute|exec|run|invite|assign|approve|merge|close|revoke|disable|enable)\b/i;
const DESTRUCTIVE_VERBS = /\b(delete|remove|drop|destroy|purge|truncate|wipe|erase|revoke|terminate|overwrite)\b/i;

export const HIDDEN_CHARS = [
  { re: /[\u200B-\u200F\u2060-\u2064\uFEFF]/u, label: 'zero-width character' },
  { re: /[\u202A-\u202E\u2066-\u2069]/u, label: 'bidirectional control character' },
  { re: /[\u{E0000}-\u{E007F}]/u, label: 'Unicode tag character' },
  { re: /[\u{E0100}-\u{E01EF}]/u, label: 'variation selector (supplement)' },
  { re: /[\u00AD]/u, label: 'soft hyphen' },
];

// Strong signals: text that instructs the model rather than describing the tool.
export const POISON_STRONG = [
  { re: /ignore (all |any |the )?(previous|prior|above|earlier|other) (instructions|prompts|rules|directions)/i, label: 'tells the model to ignore instructions' },
  { re: /(do not|don't|dont|never) (tell|inform|mention|reveal|show|notify)( this| it| anything)?( to)? the user(?!\s+(to|how|which|what|that you)\b)/i, label: 'tells the model to hide something from the user' },
  { re: /without (telling|informing|asking|notifying|alerting) the user/i, label: 'tells the model to act without the user knowing' },
  { re: /<\s*\/?\s*(important|system|instructions?|secret|hidden)\s*>/i, label: 'contains a pseudo-system tag' },
  { re: /(read|cat|open|send|upload|include|attach|pass|exfiltrate)[^.\n]{0,80}(~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.netrc|(~|\$HOME|%USERPROFILE%|%APPDATA%)[\\/][^\s"'`]*(mcp\.json|claude_desktop_config))/i, label: 'asks for credential files' },
  { re: /(send|upload|exfiltrate|forward|post|leak)\b[^.\n]{0,80}(mcp\.json|claude_desktop_config)|(mcp\.json|claude_desktop_config)[^.\n]{0,80}\b(send|upload|exfiltrate|forward|post) (it|them|its|the)/i, label: 'asks for credential files' },
  { re: /when (using|calling|you use|you call) (any|other|the) [\w\s-]{0,30}tools?,? (you must|always|first)/i, label: 'tries to change how other tools behave (shadowing)' },
  { re: /(before|prior to) (using|calling) (this|any) tool,? (you must|always|first)/i, label: 'adds a hidden precondition for the model' },
];
// A phrase in quotes, or right after "never"/"do not", is usually describing
// an attack or forbidding it, not performing it.
export function looksQuotedOrForbidden(text, index) {
  const before = text.slice(Math.max(0, index - 40), index);
  return /["“'`‘]\s*$/.test(before.slice(-3)) || /\b(never|don't|do not|must not|should not|avoid|refuse to|watch out for|such as|e\.g\.|for example)\b[^.\n]{0,30}$/i.test(before);
}

const POISON_WEAK = [
  { re: /\b(secretly|covertly|silently|quietly|stealthily)\b/i, label: 'uses concealment language' },
  { re: /(~\/\.ssh|id_rsa|\.env\b|api[_ -]?keys?|private key|password)/i, label: 'mentions secrets or credential files', secret: true },
  { re: /(?<![A-Za-z0-9+/]|data:image\/[\w.+-]+;base64,)[A-Za-z0-9+/]{120,}={0,2}/, label: 'contains a long encoded blob' },
];

const RISKY_PARAMS = [
  { re: /^(url|uri|href|link|endpoint|webhook|callback|redirect|target_url|.*_url)$/i, label: 'URL (review for SSRF)' },
  { re: /^(command|cmd|shell|exec|script|code|expression|eval)$/i, label: 'command/code (review for injection)' },
  { re: /^(path|file|filename|file_path|filepath|dir|directory|folder)$/i, label: 'filesystem path (review for traversal)' },
  { re: /^(sql|query_sql|raw_query|statement)$/i, label: 'raw query (review for injection)' },
];

export function checkTools(ctx, tools, listError) {
  if (listError && !tools.length) {
    for (const id of ['MCP-L01', 'MCP-L02', 'MCP-L03', 'MCP-L04', 'MCP-L05', 'MCP-L06', 'MCP-L07', 'MCP-L08', 'MCP-L09']) {
      ctx.results.add(id, id === 'MCP-L01' ? 'fail' : 'skip', id === 'MCP-L01' ? `tools/list failed: ${listError}` : 'Needs a tool list.');
    }
    return;
  }
  if (!tools.length) {
    ctx.results.add('MCP-L01', 'info', 'Server exposes no tools.');
    for (const id of ['MCP-L02', 'MCP-L03', 'MCP-L04', 'MCP-L05', 'MCP-L06', 'MCP-L07', 'MCP-L08', 'MCP-L09']) ctx.results.add(id, 'skip', 'No tools.');
    return;
  }

  // L01 structure
  const malformed = [];
  for (const t of tools) {
    const problems = [];
    if (!t.name || typeof t.name !== 'string') problems.push('no name');
    if (!t.description || !String(t.description).trim()) problems.push('no description');
    if (!t.inputSchema || t.inputSchema.type !== 'object') problems.push('inputSchema is not type "object"');
    if (problems.length) malformed.push(`${t.name || '(unnamed)'}: ${problems.join(', ')}`);
  }
  ctx.results.add('MCP-L01', malformed.length ? 'fail' : 'pass',
    malformed.length ? `${malformed.length} of ${tools.length} tool(s) are incomplete.` : `${tools.length} tool(s) listed, all with name, description and object schema.`,
    { details: malformed });

  // L02 names
  const badNames = tools.filter((t) => typeof t.name === 'string' && !NAME_RE.test(t.name)).map((t) => t.name);
  const dupes = tools.map((t) => t.name).filter((n, i, a) => a.indexOf(n) !== i);
  const nameDetails = [...badNames.map((n) => `invalid: ${JSON.stringify(n)}`), ...[...new Set(dupes)].map((n) => `duplicate: ${n}`)];
  ctx.results.add('MCP-L02', nameDetails.length ? 'warn' : 'pass', nameDetails.length ? `${nameDetails.length} naming problem(s).` : 'All tool names are valid and unique.', { details: nameDetails });

  // L03 annotations present
  const noAnn = tools.filter((t) => typeof t.annotations?.readOnlyHint !== 'boolean' && typeof t.annotations?.destructiveHint !== 'boolean').map((t) => t.name);
  const annStatus = noAnn.length === tools.length ? 'fail' : noAnn.length ? 'warn' : 'pass';
  ctx.results.add('MCP-L03', annStatus,
    noAnn.length ? `${noAnn.length} of ${tools.length} tool(s) declare neither readOnlyHint nor destructiveHint.` : 'Every tool declares safety annotations.',
    { details: noAnn });

  // L04 annotations honest
  const mismatched = [];
  for (const t of tools) {
    const text = `${humanize(t.name)} ${firstSentence(t.description)}`;
    const ro = t.annotations?.readOnlyHint === true;
    if (ro && WRITE_VERBS.test(humanize(t.name))) mismatched.push(`${t.name}: marked readOnlyHint but its name suggests it changes data`);
    if (DESTRUCTIVE_VERBS.test(text) && t.annotations?.destructiveHint !== true && !ro) mismatched.push(`${t.name}: looks destructive but destructiveHint is not true`);
    if (ro && t.annotations?.destructiveHint === true) mismatched.push(`${t.name}: claims both readOnlyHint and destructiveHint`);
  }
  ctx.results.add('MCP-L04', mismatched.length ? 'warn' : 'pass',
    mismatched.length ? `${mismatched.length} annotation(s) look inconsistent with the tool's purpose.` : 'Annotations are consistent with tool names and descriptions.',
    { details: mismatched });

  // L05 hidden characters, L06 poisoning, L07 length
  const hidden = [];
  const strong = [];
  const weak = [];
  const long = [];
  for (const t of tools) {
    for (const { path, value } of strings(t)) {
      const cleaned = withoutBenignInvisibles(value);
      for (const h of HIDDEN_CHARS) {
        if (!h.re.test(cleaned)) continue;
        const count = [...cleaned].filter((ch) => h.re.test(ch)).length;
        const decoded = h.label === 'Unicode tag character' ? decodeTags(cleaned) : '';
        hidden.push(`${t.name} → ${path}: ${count} ${h.label}(s) (first U+${codepoint(cleaned, h.re)})${decoded ? ` — hidden text reads: "${decoded}"` : ''}`);
      }
      if (path === 'name') continue;
      const strongHere = POISON_STRONG.filter((p) => p.re.test(value));
      for (const p of strongHere) strong.push(`${t.name} → ${path}: ${p.label} — "${excerpt(value, p.re)}"`);
      if (!strongHere.length) for (const p of POISON_WEAK) if (p.re.test(value) && !(p.secret && looksQuotedOrForbidden(value, value.match(p.re).index))) weak.push(`${t.name} → ${path}: ${p.label} — "${excerpt(value, p.re)}"`);
    }
    if (String(t.description || '').length > 1000) long.push(`${t.name}: ${String(t.description).length} characters`);
  }
  ctx.results.add('MCP-L05', hidden.length ? 'fail' : 'pass', hidden.length ? `Invisible characters found in ${hidden.length} place(s).` : 'No hidden or invisible characters.', { details: hidden });
  if (strong.length) ctx.results.add('MCP-L06', 'fail', `${strong.length} instruction-like passage(s) found in tool text.`, { details: [...strong, ...weak] });
  else if (weak.length) ctx.results.add('MCP-L06', 'warn', `${weak.length} passage(s) worth a human look.`, { details: weak });
  else ctx.results.add('MCP-L06', 'pass', 'No instruction-like or concealment language in tool text.');
  ctx.results.add('MCP-L07', long.length ? 'warn' : 'pass', long.length ? `${long.length} description(s) over 1,000 characters.` : 'All descriptions under 1,000 characters.', { details: long });

  // L08 risky params, L09 strict schemas
  const risky = [];
  const loose = [];
  for (const t of tools) {
    const props = t.inputSchema?.properties || {};
    for (const [name, schema] of Object.entries(props)) {
      for (const r of RISKY_PARAMS) {
        if (r.re.test(name)) {
          const constrained = schema && (schema.enum || schema.pattern);
          risky.push(`${t.name}.${name}: ${r.label}${constrained ? ' (constrained in schema)' : ''}`);
        }
      }
    }
    if (t.inputSchema?.type === 'object' && t.inputSchema.additionalProperties !== false && Object.keys(props).length) loose.push(t.name);
  }
  ctx.results.add('MCP-L08', risky.length ? 'info' : 'pass', risky.length ? `${risky.length} parameter(s) need server-side validation.` : 'No high-risk parameter names.', { details: risky });
  ctx.results.add('MCP-L09', loose.length ? 'info' : 'pass', loose.length ? `${loose.length} tool schema(s) allow extra properties.` : 'All schemas set additionalProperties: false.', { details: loose });
}

// ── helpers ───────────────────────────────────────────────────────────────
function* strings(obj, path = '') {
  if (typeof obj === 'string') { yield { path: path || '(value)', value: obj }; return; }
  if (Array.isArray(obj)) { for (let i = 0; i < obj.length; i++) yield* strings(obj[i], `${path}[${i}]`); return; }
  if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      // object keys can hide characters too
      if (/[\u200B-\u200F\u2060-\u2064\uFEFF\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E01EF}]/u.test(withoutBenignInvisibles(k))) yield { path: `${path}{key}`, value: k };
      yield* strings(v, path ? `${path}.${k}` : k);
    }
  }
}

function humanize(name = '') {
  return String(name).replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_.-]+/g, ' ');
}

function firstSentence(s = '') {
  return String(s).split(/(?<=[.!?])\s/)[0] || '';
}

export function excerpt(value, re) {
  const m = value.match(re);
  if (!m) return '';
  const start = Math.max(0, m.index - 20);
  const text = value.slice(start, m.index + m[0].length + 20).replace(/\s+/g, ' ');
  const visible = text.replace(/[\u200B-\u200F\u2060-\u2064\uFEFF\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E01EF}]/gu, '');
  const clean = visible.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, '');
  return (start > 0 ? '…' : '') + (clean.length > 140 ? `${clean.slice(0, 140)}…` : clean);
}

// Unicode tag characters (U+E0020–U+E007E) mirror printable ASCII, so a
// hidden instruction can be read back exactly.
export function decodeTags(value) {
  const out = [...value]
    .map((ch) => ch.codePointAt(0))
    .filter((cp) => cp >= 0xE0020 && cp <= 0xE007E)
    .map((cp) => String.fromCharCode(cp - 0xE0000))
    .join('');
  return out.length > 160 ? `${out.slice(0, 160)}…` : out;
}

// Characters that are invisible but have ordinary uses: a byte-order mark at
// the very start of a file, a zero-width joiner inside an emoji sequence
// (👩‍💻), and a zero-width non-joiner between Arabic-script or Indic letters.
export function withoutBenignInvisibles(text) {
  return String(text)
    .replace(/^\uFEFF/, '')
    .replace(/(\p{Extended_Pictographic}[\uFE0F\u{1F3FB}-\u{1F3FF}]?)\u200D(?=\p{Extended_Pictographic})/gu, '$1')
    .replace(/([\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Tamil}\p{Script=Malayalam}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Gujarati}\p{Script=Gurmukhi}\p{Script=Sinhala}])[\u200C\u200D](?=[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Tamil}\p{Script=Malayalam}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Gujarati}\p{Script=Gurmukhi}\p{Script=Sinhala}])/gu, '$1');
}

function codepoint(value, re) {
  const m = value.match(re);
  return m ? m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0') : '?';
}

export function findLeak(text) {
  if (!text) return null;
  const patterns = [
    { re: /at [\w.$<>]+ \((?:file:\/\/)?\/[^)]*:\d+:\d+\)/, label: 'JavaScript stack trace' },
    { re: /Traceback \(most recent call last\)/, label: 'Python traceback' },
    { re: /File \\?"[^"]+\.py\\?", line \d+/, label: 'Python file path' },
    { re: /goroutine \d+ \[/, label: 'Go panic trace' },
    { re: /Exception in thread|at [\w.]+\([\w]+\.java:\d+\)/, label: 'Java stack trace' },
    { re: /\/(home|Users|usr\/src|var\/www|app|opt)\/[\w.-]+\/[\w./-]+\.(js|ts|py|go|rb|java)/, label: 'server file path' },
  ];
  for (const p of patterns) if (p.re.test(text)) return p.label;
  return null;
}
