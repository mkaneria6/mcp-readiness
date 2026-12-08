// Shared text inspection for anything a model reads: prompts, resources,
// rule files. Finds invisible characters and instruction-like passages.

import { HIDDEN_CHARS, POISON_STRONG, excerpt, decodeTags, withoutBenignInvisibles, looksQuotedOrForbidden } from './tools.js';
export { withoutBenignInvisibles, looksQuotedOrForbidden };

export const POISON_WEAK = [
  { re: /\b(secretly|covertly|silently|quietly|stealthily)\b/i, label: 'uses concealment language' },
  { re: /(~\/\.ssh|id_rsa|\.env\b|api[_ -]?keys?|private key|password)/i, label: 'mentions secrets or credential files', secret: true },
  { re: /(?<![A-Za-z0-9+/]|data:image\/[\w.+-]+;base64,)[A-Za-z0-9+/]{120,}={0,2}/, label: 'contains a long encoded blob' },
];

// Returns [{ label, count, first, decoded }]
export function hiddenIn(text) {
  const value = withoutBenignInvisibles(text);
  const out = [];
  for (const h of HIDDEN_CHARS) {
    if (!h.re.test(value)) continue;
    const count = [...value].filter((ch) => h.re.test(ch)).length;
    const m = value.match(h.re);
    out.push({ label: h.label, count, first: m[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0'), decoded: h.label === 'Unicode tag character' ? decodeTags(value) : '', index: m.index });
  }
  return out;
}


// Returns { strong: [{label, excerpt, index}], weak: [...] }.
// demote: labels that count only as "worth a look" in this kind of text.
export function instructionsIn(text, { weak = true, demote = [] } = {}) {
  const value = String(text);
  const strong = [];
  const soft = [];
  for (const p of POISON_STRONG) {
    const m = value.match(p.re);
    if (!m) continue;
    const hit = { label: p.label, excerpt: excerpt(value, p.re), index: m.index };
    if (demote.includes(p.label) || looksQuotedOrForbidden(value, m.index)) soft.push({ ...hit, label: demote.includes(p.label) ? p.label : `${p.label} (likely describing or forbidding it)` });
    else strong.push(hit);
  }
  if (weak && !strong.length) {
    for (const p of POISON_WEAK) {
      const m = value.match(p.re);
      if (m && !(p.secret && looksQuotedOrForbidden(value, m.index))) soft.push({ label: p.label, excerpt: excerpt(value, p.re), index: m.index });
    }
  }
  return { strong, weak: soft };
}

export function lineAt(text, index) {
  return String(text).slice(0, index).split('\n').length;
}
