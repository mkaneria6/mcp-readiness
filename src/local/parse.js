// Lenient parsers for AI-client config files: JSON with comments and
// trailing commas (JSONC), and the subset of TOML that Codex uses for
// [mcp_servers.<name>] tables.

export function parseJsonc(text) {
  let out = '';
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (ch === '\\') { out += next ?? ''; i += 2; continue; }
      if (ch === '"') inString = false;
      i++;
      continue;
    }
    if (ch === '"') { inString = true; out += ch; i++; continue; }
    if (ch === '/' && next === '/') { while (i < text.length && text[i] !== '\n') i++; continue; }
    if (ch === '/' && next === '*') { i += 2; while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++; i += 2; continue; }
    out += ch;
    i++;
  }
  // Strip trailing commas before } or ], without touching string literals.
  let clean = '';
  inString = false;
  for (let j = 0; j < out.length; j++) {
    const ch = out[j];
    if (inString) {
      clean += ch;
      if (ch === '\\') { clean += out[++j] ?? ''; continue; }
      if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') { inString = true; clean += ch; continue; }
    if (ch === ',') {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k])) k++;
      if (out[k] === '}' || out[k] === ']') continue;
    }
    clean += ch;
  }
  if (clean.charCodeAt(0) === 0xFEFF) clean = clean.slice(1);
  return JSON.parse(clean);
}

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

// Minimal TOML: tables, dotted table headers, key = value with strings,
// numbers, booleans, arrays and inline tables. Enough for Codex config.
export function parseTomlSubset(text) {
  const root = {};
  let current = root;
  const lines = text.split(/\r?\n/);
  for (let n = 0; n < lines.length; n++) {
    let line = stripTomlComment(lines[n]).trim();
    if (!line) continue;
    const header = line.match(/^\[\s*([^\[\]]+?)\s*\]$/);
    if (header) {
      const parts = splitDotted(header[1]);
      if (parts.some((p) => UNSAFE_KEYS.has(p))) { current = Object.create(null); continue; }
      current = root;
      for (const part of parts) {
        current[part] = Object.hasOwn(current, part) && current[part] && typeof current[part] === 'object' ? current[part] : {};
        current = current[part];
      }
      continue;
    }
    if (/^\[\[/.test(line)) { current = {}; continue; } // arrays of tables: ignored
    const eq = indexOfTopLevel(line, '=');
    if (eq < 1) continue;
    const keyParts = splitDotted(line.slice(0, eq).trim());
    let raw = line.slice(eq + 1).trim();
    // Multi-line arrays / inline tables
    while (!balanced(raw) && n + 1 < lines.length) raw += ` ${stripTomlComment(lines[++n]).trim()}`;
    if (keyParts.some((p) => UNSAFE_KEYS.has(p))) continue;
    let target = current;
    for (const k of keyParts.slice(0, -1)) { target[k] = Object.hasOwn(target, k) && target[k] && typeof target[k] === 'object' ? target[k] : {}; target = target[k]; }
    try { target[keyParts.at(-1)] = parseTomlValue(raw); } catch { /* skip unparseable value */ }
  }
  return root;
}

function stripTomlComment(line) {
  let inS = false; let q = '';
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (inS) { if (c === '\\' && q === '"') { i++; continue; } if (c === q) inS = false; continue; }
    if (c === '"' || c === "'") { inS = true; q = c; continue; }
    if (c === '#') return line.slice(0, i);
  }
  return line;
}

function splitDotted(s) {
  const parts = [];
  let buf = ''; let inS = false; let q = '';
  for (const c of s) {
    if (inS) { if (c === q) { inS = false; continue; } buf += c; continue; }
    if (c === '"' || c === "'") { inS = true; q = c; continue; }
    if (c === '.') { parts.push(buf.trim()); buf = ''; continue; }
    buf += c;
  }
  parts.push(buf.trim());
  return parts.filter(Boolean);
}

function indexOfTopLevel(s, ch) {
  let inS = false; let q = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inS) { if (c === '\\' && q === '"') { i++; continue; } if (c === q) inS = false; continue; }
    if (c === '"' || c === "'") { inS = true; q = c; continue; }
    if (c === ch) return i;
  }
  return -1;
}

function balanced(s) {
  let depth = 0; let inS = false; let q = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inS) { if (c === '\\' && q === '"') { i++; continue; } if (c === q) inS = false; continue; }
    if (c === '"' || c === "'") { inS = true; q = c; continue; }
    if (c === '[' || c === '{') depth++;
    if (c === ']' || c === '}') depth--;
  }
  return depth <= 0;
}

function parseTomlValue(raw) {
  const p = { s: raw, i: 0 };
  return readValue(p);
}

function skipWs(p) { while (p.i < p.s.length && /[\s,]/.test(p.s[p.i])) p.i++; }

function readValue(p) {
  skipWs(p);
  const c = p.s[p.i];
  if (c === '"' || c === "'") return readString(p);
  if (c === '[') {
    p.i++;
    const arr = [];
    for (;;) {
      skipWs(p);
      if (p.s[p.i] === ']' || p.i >= p.s.length) { p.i++; return arr; }
      arr.push(readValue(p));
    }
  }
  if (c === '{') {
    p.i++;
    const obj = {};
    for (;;) {
      skipWs(p);
      if (p.s[p.i] === '}' || p.i >= p.s.length) { p.i++; return obj; }
      let key = '';
      if (p.s[p.i] === '"' || p.s[p.i] === "'") key = readString(p);
      else { while (p.i < p.s.length && /[A-Za-z0-9_\-.]/.test(p.s[p.i])) key += p.s[p.i++]; }
      skipWs(p);
      if (p.s[p.i] === '=') p.i++;
      const val = readValue(p);
      if (!UNSAFE_KEYS.has(key)) obj[key] = val;
    }
  }
  let tok = '';
  while (p.i < p.s.length && !/[,\]}\s]/.test(p.s[p.i])) tok += p.s[p.i++];
  if (tok === 'true') return true;
  if (tok === 'false') return false;
  if (/^[+-]?\d[\d_]*(\.\d+)?$/.test(tok)) return Number(tok.replace(/_/g, ''));
  return tok;
}

function readString(p) {
  const q = p.s[p.i];
  if (p.s.startsWith(q.repeat(3), p.i)) {
    const end = p.s.indexOf(q.repeat(3), p.i + 3);
    const v = p.s.slice(p.i + 3, end === -1 ? undefined : end);
    p.i = end === -1 ? p.s.length : end + 3;
    return v;
  }
  p.i++;
  let out = '';
  while (p.i < p.s.length && p.s[p.i] !== q) {
    if (q === '"' && p.s[p.i] === '\\') {
      const n = p.s[p.i + 1];
      out += { n: '\n', t: '\t', '"': '"', '\\': '\\' }[n] ?? n;
      p.i += 2;
      continue;
    }
    out += p.s[p.i++];
  }
  p.i++;
  return out;
}
