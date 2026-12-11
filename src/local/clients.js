// Where each AI client keeps its MCP configuration, per platform.
// Sources are listed in the README; every path was checked against the
// client's own documentation or source in November 2026 (Kiro, Qwen Code
// and Kilo Code in December 2026).

import { join } from 'node:path';

// scope: 'user' (applies everywhere), 'project' (in a repository), 'managed' (set by IT)
// key: where servers live in the parsed file
export function clientConfigs({ home, platform = process.platform, appData, project, env = process.env }) {
  const mac = platform === 'darwin';
  const win = platform === 'win32';
  const appSupport = (name) => (mac ? join(home, 'Library', 'Application Support', name) : win ? join(appData || join(home, 'AppData', 'Roaming'), name) : join(home, '.config', name));
  const claudeHome = env.CLAUDE_CONFIG_DIR || home;
  const copilotHome = env.COPILOT_HOME || join(home, '.copilot');
  const vscodeUser = (variant) => join(appSupport(variant), 'User');
  const list = [
    { client: 'Claude Desktop', scope: 'user', path: join(appSupport('Claude'), 'claude_desktop_config.json'), format: 'json', key: 'mcpServers' },
    { client: 'Claude Code', scope: 'user', path: join(claudeHome, '.claude.json'), format: 'json', key: 'claude-code' },
    { client: 'Claude Code', scope: 'managed', path: mac ? '/Library/Application Support/ClaudeCode/managed-mcp.json' : win ? 'C:\\ProgramData\\ClaudeCode\\managed-mcp.json' : '/etc/claude-code/managed-mcp.json', format: 'json', key: 'mcpServers' },
    { client: 'Cursor', scope: 'user', path: join(home, '.cursor', 'mcp.json'), format: 'json', key: 'mcpServers' },
    { client: 'VS Code', scope: 'user', path: join(vscodeUser('Code'), 'mcp.json'), format: 'json', key: 'servers' },
    { client: 'VS Code Insiders', scope: 'user', path: join(vscodeUser('Code - Insiders'), 'mcp.json'), format: 'json', key: 'servers' },
    { client: 'Windsurf', scope: 'user', path: join(home, '.codeium', 'windsurf', 'mcp_config.json'), format: 'json', key: 'mcpServers' },
    { client: 'GitHub Copilot CLI', scope: 'user', path: join(copilotHome, 'mcp-config.json'), format: 'json', key: 'mcpServers-or-bare' },
    { client: 'Gemini CLI', scope: 'user', path: join(home, '.gemini', 'settings.json'), format: 'json', key: 'mcpServers' },
    { client: 'Antigravity', scope: 'user', path: join(home, '.gemini', 'antigravity', 'mcp_config.json'), format: 'json', key: 'mcpServers' },
    { client: 'Antigravity', scope: 'user', path: join(home, '.gemini', 'config', 'mcp_config.json'), format: 'json', key: 'mcpServers' },
    { client: 'Codex', scope: 'user', path: join(home, '.codex', 'config.toml'), format: 'toml', key: 'mcp_servers' },
    { client: 'Cline', scope: 'user', path: join(home, '.cline', 'data', 'settings', 'cline_mcp_settings.json'), format: 'json', key: 'mcpServers' },
    { client: 'Cline', scope: 'user', path: join(vscodeUser('Code'), 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json'), format: 'json', key: 'mcpServers' },
    { client: 'Kiro', scope: 'user', path: join(home, '.kiro', 'settings', 'mcp.json'), format: 'json', key: 'mcpServers' },
    { client: 'Qwen Code', scope: 'user', path: join(home, '.qwen', 'settings.json'), format: 'json', key: 'mcpServers' },
    { client: 'Kilo Code', scope: 'user', path: join(home, '.config', 'kilo', 'kilo.jsonc'), format: 'json', key: 'mcp' },
    { client: 'Kilo Code', scope: 'user', path: join(home, '.config', 'kilo', 'kilo.json'), format: 'json', key: 'mcp' },
    { client: 'Zed', scope: 'user', path: mac || !win ? join(home, '.config', 'zed', 'settings.json') : join(appData || join(home, 'AppData', 'Roaming'), 'Zed', 'settings.json'), format: 'json', key: 'context_servers' },
  ];
  if (project) {
    list.push(
      { client: 'Claude Code / VS Code', scope: 'project', path: join(project, '.mcp.json'), format: 'json', key: 'mcpServers' },
      { client: 'Cursor', scope: 'project', path: join(project, '.cursor', 'mcp.json'), format: 'json', key: 'mcpServers' },
      { client: 'VS Code', scope: 'project', path: join(project, '.vscode', 'mcp.json'), format: 'json', key: 'servers' },
      { client: 'GitHub Copilot', scope: 'project', path: join(project, '.github', 'mcp.json'), format: 'json', key: 'mcpServers-or-bare' },
      { client: 'Gemini CLI', scope: 'project', path: join(project, '.gemini', 'settings.json'), format: 'json', key: 'mcpServers' },
      { client: 'Codex', scope: 'project', path: join(project, '.codex', 'config.toml'), format: 'toml', key: 'mcp_servers' },
      { client: 'Roo Code', scope: 'project', path: join(project, '.roo', 'mcp.json'), format: 'json', key: 'mcpServers' },
      { client: 'Kiro', scope: 'project', path: join(project, '.kiro', 'settings', 'mcp.json'), format: 'json', key: 'mcpServers' },
      { client: 'Qwen Code', scope: 'project', path: join(project, '.qwen', 'settings.json'), format: 'json', key: 'mcpServers' },
      { client: 'Kilo Code', scope: 'project', path: join(project, 'kilo.jsonc'), format: 'json', key: 'mcp' },
      { client: 'Kilo Code', scope: 'project', path: join(project, '.kilo', 'kilo.jsonc'), format: 'json', key: 'mcp' },
    );
  }
  return list;
}

// Turn a parsed config into a list of { name, server, origin } entries.
export function extractServers(def, doc) {
  if (!doc || typeof doc !== 'object') return [];
  const out = [];
  const take = (map, origin) => {
    if (!map || typeof map !== 'object' || Array.isArray(map)) return;
    for (const [name, server] of Object.entries(map)) {
      if (server && typeof server === 'object' && !Array.isArray(server)) out.push({ name, server, origin });
    }
  };
  if (def.key === 'claude-code') {
    take(doc.mcpServers, 'user scope');
    for (const [projPath, proj] of Object.entries(doc.projects || {})) take(proj?.mcpServers, `local scope: ${projPath}`);
  } else if (def.key === 'mcpServers-or-bare') {
    if (doc.mcpServers) take(doc.mcpServers, null);
    else take(Object.fromEntries(Object.entries(doc).filter(([, v]) => v && typeof v === 'object' && (v.command || v.url))), null);
  } else if (def.key === 'context_servers') {
    // Zed: { context_servers: { name: { command: { path, args, env } | command, args, env } } }
    for (const [name, s] of Object.entries(doc.context_servers || {})) {
      if (!s || typeof s !== 'object') continue;
      const cmd = s.command && typeof s.command === 'object' ? s.command : s;
      out.push({ name, server: { command: cmd.path || cmd.command, args: cmd.args, env: cmd.env, url: s.url, headers: s.headers }, origin: null });
    }
  } else {
    take(doc[def.key], null);
  }
  return out;
}

// Normalise the many spellings of a server entry.
export function normaliseServer(raw) {
  const url = raw.url || raw.serverUrl || raw.httpUrl || raw.uri || null;
  const headers = raw.headers || raw.http_headers || {};
  const env = raw.env || raw.environment || {};
  const args = Array.isArray(raw.args) ? raw.args.map(String) : [];
  const command = typeof raw.command === 'string' ? raw.command : Array.isArray(raw.command) ? raw.command[0] : null;
  const extraArgs = Array.isArray(raw.command) ? raw.command.slice(1).map(String) : [];
  return {
    transport: url ? 'http' : command ? 'stdio' : 'unknown',
    url,
    headers: headers && typeof headers === 'object' ? headers : {},
    env: env && typeof env === 'object' ? env : {},
    command,
    args: [...extraArgs, ...args],
    disabled: raw.disabled === true || raw.enabled === false,
    autoApprove: raw.autoApprove || raw.alwaysAllow || null,
    trust: raw.trust === true,
    raw,
  };
}
