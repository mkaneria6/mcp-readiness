// Secret detection for config values: known token formats first, then a
// randomness check for values stored under sensitive names. Secrets are
// always masked before they reach any output.

export const SIGNATURES = [
  { re: /\bsk-ant-[A-Za-z0-9_-]{20,}/, label: 'Anthropic API key' },
  { re: /\bsk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_-]{20,}/, label: 'OpenAI-style API key' },
  { re: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/, label: 'GitHub token' },
  { re: /\bgithub_pat_[A-Za-z0-9_]{40,}\b/, label: 'GitHub fine-grained token' },
  { re: /\bglpat-[A-Za-z0-9_-]{20,}/, label: 'GitLab token' },
  { re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/, label: 'Slack token' },
  { re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/, label: 'AWS access key ID' },
  { re: /\bAIza[0-9A-Za-z_-]{35}\b/, label: 'Google API key' },
  { re: /\bnpm_[A-Za-z0-9]{36}\b/, label: 'npm token' },
  { re: /\bsbp_[a-f0-9]{40}\b/, label: 'Supabase token' },
  { re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/, label: 'Stripe live key' },
  { re: /\blin_api_[A-Za-z0-9]{30,}/, label: 'Linear API key' },
  { re: /\bntn_[A-Za-z0-9]{40,}|\bsecret_[A-Za-z0-9]{43}\b/, label: 'Notion token' },
  { re: /\bhf_[A-Za-z0-9]{30,}\b/, label: 'Hugging Face token' },
  { re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/, label: 'private key' },
  { re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s/@]+:[^@\s]{3,}@/i, label: 'database URL with password' },
  { re: /\bhttps?:\/\/[^:\s/@]+:[^@\s]{6,}@/i, label: 'URL with embedded password' },
];

const SENSITIVE_NAME = /(key|token|secret|passw(or)?d|pwd|auth|credential|bearer|cookie|session|private)/i;
export const INTERPOLATED = /\$\{[^}]+\}|\$env:|\$[A-Z_][A-Z0-9_]*\b|%[A-Z_][A-Z0-9_]*%|\{\{[^}]+\}\}/;
const PLACEHOLDER = /^(<.*>|your[_ -]?.*|x{4,}|\*{3,}|changeme|replace[_ -]?me|todo|example.*|placeholder|dummy|test|none|null|true|false)$/i;
// A file path (e.g. GMAIL_CREDENTIALS_PATH=~/.gmail-mcp/keys.json) says where a
// secret lives; it is not the secret. Matches absolute, home, relative, Windows
// drive, UNC and file:// paths with at least two segments. Base64 padding (+ =)
// rules a value out, so a token that happens to start with "/" is still checked.
const FILE_PATH = /^(?:file:\/\/|~|\.{1,2}|[A-Za-z]:|\\\\[^\\/]+)?[\\/](?:[^\\/]+[\\/])+[^\\/]*$/;
export function looksLikePath(v) {
  return FILE_PATH.test(v) && !/[+=]/.test(v);
}

export function entropy(s) {
  const freq = {};
  for (const ch of s) freq[ch] = (freq[ch] || 0) + 1;
  let h = 0;
  for (const n of Object.values(freq)) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

export function mask(secret) {
  const s = String(secret);
  if (s.length <= 8) return '••••';
  const prefix = s.match(/^[a-z]{2,6}[_-](?:[a-z]+[_-])?/i)?.[0] || s.slice(0, 4);
  return `${prefix.slice(0, 12)}••••${s.slice(-4)}`;
}

// The secret itself rides along as a non-enumerable property, so it can be
// fingerprinted (fleet reports) but never lands in JSON or a report.
function withRaw(hit, raw) {
  Object.defineProperty(hit, 'raw', { value: raw, enumerable: false });
  return hit;
}

// Find secrets in one value. `name` is the env/header key, if any.
export function findSecretsInValue(value, name = '') {
  if (typeof value !== 'string' || !value) return [];
  const hits = [];
  for (const sig of SIGNATURES) {
    const m = value.match(sig.re);
    if (m && !INTERPOLATED.test(m[0])) hits.push(withRaw({ label: sig.label, masked: maskMatch(m[0], sig.label) }, m[0]));
  }
  if (hits.length) return hits;
  if (name && SENSITIVE_NAME.test(name) && !INTERPOLATED.test(value)) {
    const v = value.replace(/^(Bearer|Basic|Token)\s+/i, '').trim();
    if (v.length >= 16 && !PLACEHOLDER.test(v) && !/\s/.test(v) && !looksLikePath(v) && entropy(v) >= 3.5) {
      hits.push(withRaw({ label: `high-entropy value in ${name}`, masked: mask(v) }, v));
    }
  }
  return hits;
}

export function maskMatch(m, label) {
  if (label.includes('URL')) return m.replace(/:\/\/([^:\s/@]+):[^@\s]+@/, '://$1:••••@');
  if (label === 'private key') return '-----BEGIN … PRIVATE KEY-----';
  return mask(m);
}

// Mask every known secret format inside a piece of free text (used for
// inventory lines and anything else that echoes config values).
export function redactText(text) {
  let out = String(text ?? '');
  for (const sig of SIGNATURES) {
    const re = new RegExp(sig.re.source, sig.re.flags.includes('g') ? sig.re.flags : `${sig.re.flags}g`);
    out = out.replace(re, (m) => maskMatch(m, sig.label));
  }
  return out;
}

// Walk every place a server can carry a credential.
export function findSecretsInServer(server) {
  const out = [];
  for (const [k, v] of Object.entries(server.env || {})) for (const h of findSecretsInValue(String(v ?? ''), k)) out.push(withRaw({ ...h, field: `env.${k}`, key: k }, h.raw));
  for (const [k, v] of Object.entries(server.headers || {})) for (const h of findSecretsInValue(String(v ?? ''), k)) out.push(withRaw({ ...h, field: `headers.${k}`, key: k }, h.raw));
  server.args.forEach((a, i) => {
    const prev = server.args[i - 1] || '';
    const flagName = /^--?[\w-]+$/.test(prev) ? prev.replace(/^-+/, '') : '';
    const inline = a.match(/^--?([\w-]+)=(.+)$/);
    const hits = inline ? findSecretsInValue(inline[2], inline[1]) : findSecretsInValue(a, flagName);
    for (const h of hits) out.push(withRaw({ ...h, field: `args[${i}]`, key: inline?.[1] || flagName || 'arg' }, h.raw));
  });
  if (server.url) {
    try {
      const u = new URL(server.url);
      for (const [k, v] of u.searchParams) for (const h of findSecretsInValue(v, k)) out.push(withRaw({ ...h, field: `url ?${k}=`, key: k }, h.raw));
      if (u.password) out.push(withRaw({ label: 'password in URL', masked: `${u.username}:••••`, field: 'url', key: 'url' }, u.password));
    } catch { /* not a URL */ }
  }
  return out;
}

// How to reference a secret instead of pasting it, per client.
export function secretFixHint(client, key) {
  const name = String(key || 'SECRET').toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'SECRET';
  if (/Cursor/.test(client)) return `use "\${env:${name}}" and set ${name} in your shell profile`;
  if (/^VS Code/.test(client)) return `use "\${input:${name.toLowerCase().replace(/_/g, '-')}}" with an inputs entry (VS Code stores it securely)`;
  if (/Claude Code/.test(client)) return `use "\${${name}}" and set ${name} in your environment`;
  if (/Codex/.test(client)) return `move it to an environment variable and reference it (for example env_vars = ["${name}"] or bearer_token_env_var)`;
  if (/Gemini/.test(client)) return `use "$${name}" and set ${name} in your environment`;
  return 'load it from an environment variable or your OS keychain instead of the config file';
}
