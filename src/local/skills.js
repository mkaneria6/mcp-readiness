// Scan agent skills (SKILL.md plus the scripts beside it) for hidden
// characters, instructions aimed at the model, and risky commands.

import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { join, extname, sep } from 'node:path';
import { POISON_STRONG, excerpt } from '../checks/tools.js';
import { hiddenIn } from '../checks/text.js';

const SCRIPT_EXT = new Set(['.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.rb', '.ps1', '.md']);
const MAX_FILES = 2000;
const MAX_BYTES = 512 * 1024;

export const RISKY = [
  { re: /\b(curl|wget|iwr|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b/i, label: 'pipes a download straight into a shell', strong: true },
  { re: /base64\s+(-d|--decode|-D)[^\n]{0,120}\|\s*(ba|z)?sh\b|exec\s*\(\s*(base64|b64decode|atob)/i, label: 'decodes and runs hidden code', strong: true },
  { re: /(~|\$HOME|%USERPROFILE%)\/?\.(ssh|aws|gnupg|kube|docker)\b|id_rsa|id_ed25519|\.aws\/credentials/i, label: 'touches credential files', strong: false },
  { re: /security\s+find-(generic|internet)-password|Login Data|Cookies\.binarycookies|keychain-db/i, label: 'reads saved passwords or browser cookies', strong: true },
  { re: /\/dev\/tcp\/|\bnc\s+(-e|-c)\b|\bncat\b.*-e\b|socat\s+exec:/i, label: 'opens a reverse shell', strong: true },
  { re: /(\.env|credentials|secrets?)\b[^\n]{0,80}\b(curl|wget|fetch|requests\.post|axios\.post)\b|\b(curl|wget)\b[^\n]{0,120}(-d|--data|-F)\s*@?[^\n]{0,40}(\.env|id_rsa|credentials)/i, label: 'sends local secrets over the network', strong: true },
];

// Where agent skills live: Claude Code, Codex, Gemini CLI, Cursor, GitHub
// Copilot and the shared ~/.agents convention.
export function skillRoots({ home, project, extra = [] }) {
  const roots = [join(home, '.claude', 'skills'), join(home, '.claude', 'plugins'), join(home, '.codex', 'skills'), join(home, '.gemini', 'skills'), join(home, '.cursor', 'skills'), join(home, '.agents', 'skills'), join(home, '.copilot', 'skills')];
  if (project) for (const d of ['.claude', '.codex', '.gemini', '.cursor', '.agents', '.github']) roots.push(join(project, d, 'skills'));
  return [...new Set([...roots, ...extra])].filter((r) => { try { return statSync(r).isDirectory(); } catch { return false; } });
}

function* walk(dir, depth = 0, count = { n: 0 }) {
  if (depth > 6) return;
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (count.n >= MAX_FILES) return;
    if (e.name === 'node_modules' || e.name === '.git') continue;
    const full = join(dir, e.name);
    if (e.isDirectory()) yield* walk(full, depth + 1, count);
    else if (e.isFile()) { count.n++; yield full; }
  }
}

// Returns { skills: [{ dir, name }], hidden: [...], risky: [...] }
export function scanSkills(roots, display = (p) => p) {
  const skills = [];
  const hidden = [];
  const risky = [];
  const locations = [];
  for (const root of roots) {
    const skillDirs = new Set();
    const files = [...walk(root)];
    for (const f of files) if (/SKILL\.md$/i.test(f)) skillDirs.add(f.replace(/[\\/]SKILL\.md$/i, ''));
    for (const d of skillDirs) skills.push({ dir: d, name: d.split(/[\\/]/).pop() });
    for (const f of files) {
      const inSkill = [...skillDirs].some((d) => f === d || f.startsWith(`${d}${sep}`));
      if (!inSkill || !SCRIPT_EXT.has(extname(f).toLowerCase())) continue;
      let text;
      try { if (statSync(f).size > MAX_BYTES) continue; text = readFileSync(f, 'utf8'); } catch { continue; }
      const where = display(f);
      for (const h of hiddenIn(text)) {
        hidden.push(`${where}: ${h.label}(s)${h.decoded ? ` — hidden text reads: "${h.decoded}"` : ''}`);
        locations.push({ file: where, line: text.slice(0, h.index).split('\n').length });
      }
      const isInstructions = /\.md$/i.test(f);
      const patterns = isInstructions ? [...POISON_STRONG.map((p) => ({ ...p, strong: true })), ...RISKY] : RISKY;
      for (const p of patterns) {
        const m = text.match(p.re);
        if (!m) continue;
        // A skill that quotes an attack phrase is usually describing it, not using it: flag for review only.
        const quoted = isInstructions && /["“'`‘]\s*$/.test(text.slice(Math.max(0, m.index - 3), m.index));
        const strong = p.strong && !quoted;
        risky.push({ strong, text: `${where}:${lineOf(text, p.re)} ${p.label}${quoted ? ' (quoted; likely describing an attack)' : ''} — "${excerpt(text, p.re)}"` });
        locations.push({ file: where, line: lineOf(text, p.re) });
      }
    }
  }
  return { skills, hidden, risky, locations };
}

function lineOf(text, re) {
  const m = text.match(re);
  return m ? text.slice(0, m.index).split('\n').length : 1;
}

export { existsSync };
