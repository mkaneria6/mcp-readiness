// Shared text inspection for anything a model reads: prompts, resources,
// rule files. Finds invisible characters and instruction-like passages.

import { HIDDEN_CHARS, POISON_STRONG, excerpt, decodeTags } from './tools.js';

export const POISON_WEAK = [
  { re: /\b(secretly|covertly|silently|quietly|stealthily)\b/i, label: 'uses concealment language' },
  { re: /(~\/\.ssh|id_rsa|\.env\b|api[_ -]?keys?|private key|password)/i, label: 'mentions secrets or credential files' },
  { re: /[A-Za-z0-9+/]{120,}={0,2}/, label: 'contains a long encoded blob' },
];

// Characters that are invisible but have ordinary uses: a byte-order mark at
// the very start of a file, a zero-width joiner inside an emoji sequence
// (👩‍💻), and a zero-width non-joiner between Arabic-script or Indic letters.
export function withoutBenignInvisibles(text) {
  return String(text)
    .replace(/^﻿/, '')
    .replace(/(\p{Extended_Pictographic}[️\u{1F3FB}-\u{1F3FF}]?)‍(?=\p{Extended_Pictographic})/gu, '$1')
    .replace(/([\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Tamil}\p{Script=Malayalam}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Gujarati}\p{Script=Gurmukhi}\p{Script=Sinhala}])[‌‍](?=[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Tamil}\p{Script=Malayalam}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Gujarati}\p{Script=Gurmukhi}\p{Script=Sinhala}])/gu, '$1');
}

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

// A phrase in quotes, or right after "never"/"do not", is usually describing
// an attack or forbidding it, not performing it.
export function looksQuotedOrForbidden(text, index) {
  const before = text.slice(Math.max(0, index - 40), index);
  return /["“'`‘]\s*$/.test(before.slice(-3)) || /\b(never|don't|do not|must not|should not|avoid|refuse to|watch out for|such as|e\.g\.|for example)\b[^.\n]{0,30}$/i.test(before);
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
      if (m) soft.push({ label: p.label, excerpt: excerpt(value, p.re), index: m.index });
    }
  }
  return { strong, weak: soft };
}

export function lineAt(text, index) {
  return String(text).slice(0, index).split('\n').length;
}
