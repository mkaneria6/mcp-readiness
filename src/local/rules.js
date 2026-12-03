// AI rule and instruction files: the always-on context every coding
// assistant reads (CLAUDE.md, AGENTS.md, .cursorrules, Copilot instructions…).
// A poisoned rule file steers every answer, and hidden Unicode makes the
// poison invisible in editors and pull requests ("Rules File Backdoor").

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, basename } from 'node:path';
import { hiddenIn, instructionsIn, looksQuotedOrForbidden, lineAt } from '../checks/text.js';
import { excerpt } from '../checks/tools.js';
import { RISKY } from './skills.js';

const MAX_FILES = 500;
const MAX_BYTES = 512 * 1024;
const MAX_WALK = 8000;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', 'vendor', '.venv', 'venv', '__pycache__', '.next', 'coverage', 'target', '.turbo', '.cache', 'Pods', 'DerivedData']);

// Single files, relative to a project folder.
const PROJECT_FILES = [
  ['CLAUDE.md', 'Claude Code'], ['CLAUDE.local.md', 'Claude Code'], ['.claude/CLAUDE.md', 'Claude Code'],
  ['AGENTS.md', 'Codex and other agents'], ['AGENTS.override.md', 'Codex'],
  ['GEMINI.md', 'Gemini CLI'],
  ['.cursorrules', 'Cursor'],
  ['.windsurfrules', 'Windsurf'],
  ['.github/copilot-instructions.md', 'GitHub Copilot'],
  ['.clinerules', 'Cline'], ['.roorules', 'Roo Code'],
  ['.junie/guidelines.md', 'JetBrains Junie'],
  ['.idx/airules.md', 'Firebase Studio'],
];
// Folders of rule files, relative to a project folder: [dir, tool, filename test]
const PROJECT_DIRS = [
  ['.claude/commands', 'Claude Code commands', /\.md$/i], ['.claude/agents', 'Claude Code agents', /\.md$/i],
  ['.cursor/rules', 'Cursor', /\.(mdc|md)$/i],
  ['.windsurf/rules', 'Windsurf', /\.md$/i],
  ['.github/instructions', 'GitHub Copilot', /\.instructions\.md$/i], ['.github/prompts', 'GitHub Copilot prompts', /\.prompt\.md$/i],
  ['.github/chatmodes', 'GitHub Copilot chat modes', /\.md$/i], ['.github/agents', 'GitHub Copilot agents', /\.md$/i],
  ['.clinerules', 'Cline', /\.(md|txt)$/i], ['.roo/rules', 'Roo Code', /\.(md|txt)$/i],
  ['.amazonq/rules', 'Amazon Q', /\.md$/i], ['.continue/rules', 'Continue', /\.(md|ya?ml)$/i],
  ['.kiro/steering', 'Kiro', /\.md$/i], ['.trae/rules', 'Trae', /\.md$/i],
];
// Names that also count when nested deeper in a monorepo.
const NESTED_NAMES = new Map([['CLAUDE.md', 'Claude Code'], ['AGENTS.md', 'Codex and other agents'], ['GEMINI.md', 'Gemini CLI'], ['.cursorrules', 'Cursor'], ['.windsurfrules', 'Windsurf']]);

function vscodeUserDir({ home, platform, appData }) {
  if (platform === 'win32') return appData ? join(appData, 'Code', 'User') : null;
  if (platform === 'darwin') return join(home, 'Library', 'Application Support', 'Code', 'User');
  return join(home, '.config', 'Code', 'User');
}

function userLocations({ home, platform, appData }) {
  const files = [
    [join(home, '.claude', 'CLAUDE.md'), 'Claude Code'],
    [join(home, '.codex', 'AGENTS.md'), 'Codex'], [join(home, '.codex', 'AGENTS.override.md'), 'Codex'],
    [join(home, '.gemini', 'GEMINI.md'), 'Gemini CLI'],
    [join(home, '.codeium', 'windsurf', 'memories', 'global_rules.md'), 'Windsurf'],
  ];
  const dirs = [
    [join(home, '.claude', 'commands'), 'Claude Code commands', /\.md$/i], [join(home, '.claude', 'agents'), 'Claude Code agents', /\.md$/i],
    [join(home, '.codex', 'prompts'), 'Codex prompts', /\.md$/i],
    [join(home, '.gemini', 'extensions'), 'Gemini CLI extensions', /(^|[\\/])GEMINI\.md$|\.toml$/i],
    [join(home, '.gemini', 'commands'), 'Gemini CLI commands', /\.toml$/i],
    [join(home, '.continue', 'rules'), 'Continue', /\.(md|ya?ml)$/i],
    [join(home, '.kiro', 'steering'), 'Kiro', /\.md$/i],
  ];
  const vs = vscodeUserDir({ home, platform, appData });
  if (vs) dirs.push([join(vs, 'prompts'), 'VS Code Copilot prompts', /\.(prompt|instructions|chatmode|agent)\.md$/i]);
  return { files, dirs };
}

function isFile(p) { try { return statSync(p).isFile(); } catch { return false; } }
function isDir(p) { try { return statSync(p).isDirectory(); } catch { return false; } }

function* walk(dir, test, depth = 0, budget = { n: 0 }) {
  if (depth > 6 || budget.n > MAX_WALK) return;
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    if (++budget.n > MAX_WALK) return;
    if (SKIP_DIRS.has(e.name)) continue;
    const full = join(dir, e.name);
    if (e.isDirectory()) yield* walk(full, test, depth + 1, budget);
    else if (e.isFile() && test.test(full)) yield full;
  }
}

// Returns [{ path, tool, scope }]
export function ruleFiles({ home, project, platform = process.platform, appData = process.env.APPDATA, extra = [] }) {
  const out = new Map();
  const add = (path, tool, scope) => { if (out.size < MAX_FILES && !out.has(path) && isFile(path)) out.set(path, { path, tool, scope }); };
  const u = userLocations({ home, platform, appData });
  for (const [p, tool] of u.files) add(p, tool, 'user');
  for (const [d, tool, test] of u.dirs) if (isDir(d)) for (const f of walk(d, test)) add(f, tool, 'user');
  if (project) {
    for (const [rel, tool] of PROJECT_FILES) add(join(project, rel), tool, 'project');
    for (const [rel, tool, test] of PROJECT_DIRS) { const d = join(project, rel); if (isDir(d)) for (const f of walk(d, test)) add(f, tool, 'project'); }
    // Nested rule files in a monorepo (packages/api/CLAUDE.md, …)
    for (const f of walk(project, /(^|[\\/])(CLAUDE\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules)$/)) add(f, NESTED_NAMES.get(basename(f)), 'project');
  }
  for (const d of extra) if (isDir(d)) for (const f of walk(d, /\.(md|mdc|txt|toml|ya?ml)$/i)) add(f, 'extra', 'extra');
  return [...out.values()];
}

// Rule files legitimately use <important> tags and "before calling any tool"
// house rules, and install docs often show `curl … | sh`: review, not alarm.
const DEMOTE = ['contains a pseudo-system tag', 'adds a hidden precondition for the model', 'tries to change how other tools behave (shadowing)'];
const REVIEW_ONLY_RISKY = new Set(['pipes a download straight into a shell', 'touches credential files']);

// Returns { hidden: [...], strong: [...], weak: [...], locations: [...] }
export function scanRuleFiles(files, display = (p) => p) {
  const hidden = [];
  const strong = [];
  const weak = [];
  const locations = [];
  for (const f of files) {
    let text;
    try { if (statSync(f.path).size > MAX_BYTES) continue; text = readFileSync(f.path, 'utf8'); } catch { continue; }
    const where = `${display(f.path)} (${f.tool})`;
    for (const h of hiddenIn(text)) {
      hidden.push(`${where}:${lineAt(text, h.index)} ${h.count} ${h.label}(s) (first U+${h.first})${h.decoded ? ` — hidden text reads: "${h.decoded}"` : ''}`);
      locations.push({ file: display(f.path), line: lineAt(text, h.index) });
    }
    const found = instructionsIn(text, { weak: false, demote: DEMOTE });
    for (const s of found.strong) { strong.push(`${where}:${lineAt(text, s.index)} ${s.label} — "${s.excerpt}"`); locations.push({ file: display(f.path), line: lineAt(text, s.index) }); }
    for (const w of found.weak) weak.push(`${where}:${lineAt(text, w.index)} ${w.label} — "${w.excerpt}"`);
    for (const p of RISKY) {
      const m = text.match(p.re);
      if (!m) continue;
      const line = `${where}:${lineAt(text, m.index)} ${p.label} — "${excerpt(text, p.re)}"`;
      if (p.strong && !REVIEW_ONLY_RISKY.has(p.label) && !looksQuotedOrForbidden(text, m.index)) { strong.push(line); locations.push({ file: display(f.path), line: lineAt(text, m.index) }); }
      else weak.push(line);
    }
  }
  return { hidden, strong, weak, locations };
}
