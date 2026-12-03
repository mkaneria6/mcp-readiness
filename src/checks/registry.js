// Every check the scanner can run. Each one cites the rule it tests, so a
// finding is evidence a vendor can show a buyer, not an opinion.

const SPEC = 'https://modelcontextprotocol.io/specification/2026-07-28';
export const REF = {
  auth: `${SPEC}/basic/authorization`,
  authTokenHandling: `${SPEC}/basic/authorization#token-handling`,
  authScope: `${SPEC}/basic/authorization#scope-selection-strategy`,
  authRefresh: `${SPEC}/basic/authorization#refresh-tokens`,
  authIss: `${SPEC}/basic/authorization#authorization-response-validation`,
  authOverview: `${SPEC}/basic/authorization#overview`,
  security: `${SPEC}/basic/authorization/security-considerations`,
  securityPkce: `${SPEC}/basic/authorization/security-considerations#authorization-code-protection`,
  securityComms: `${SPEC}/basic/authorization/security-considerations#communication-security`,
  securityAudience: `${SPEC}/basic/authorization/security-considerations#access-token-privilege-restriction`,
  transports: `${SPEC}/basic/transports`,
  tools: `${SPEC}/server/tools`,
  prompts: `${SPEC}/server/prompts`,
  resources: `${SPEC}/server/resources`,
  stateless: 'https://blog.modelcontextprotocol.io/posts/2026-07-28/',
  bestPractices: 'https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices',
  nsa: 'https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf',
  rfc9728: 'https://datatracker.ietf.org/doc/html/rfc9728',
  rfc8414: 'https://datatracker.ietf.org/doc/html/rfc8414',
  rfc9116: 'https://www.rfc-editor.org/rfc/rfc9116',
  claudeDirectory: 'https://support.claude.com/en/articles/12922490',
};

// severity: high | medium | low | info  (info never affects the grade)
export const CHECKS = [
  // ── Transport ────────────────────────────────────────────────────────────
  { id: 'MCP-T01', category: 'Transport', severity: 'high', title: 'Endpoint is served over HTTPS',
    ref: REF.securityComms, fix: 'Serve the MCP endpoint over HTTPS. Plain HTTP is only acceptable on localhost.' },
  { id: 'MCP-T02', category: 'Transport', severity: 'low', title: 'HTTPS responses send Strict-Transport-Security',
    ref: REF.securityComms, fix: 'Add a Strict-Transport-Security header (for example max-age=31536000).' },

  // ── Authorization (passive) ─────────────────────────────────────────────
  { id: 'MCP-A01', category: 'Authorization', severity: 'medium', title: 'Unauthenticated access is deliberate',
    ref: REF.auth, fix: 'Require OAuth for any server that touches user data or can change state. Public read-only servers can stay open.' },
  { id: 'MCP-A02', category: 'Authorization', severity: 'medium', title: '401 response carries a WWW-Authenticate Bearer challenge with resource_metadata',
    ref: REF.authScope, fix: 'Return `WWW-Authenticate: Bearer resource_metadata="<PRM URL>", scope="<scopes>"` on every 401.' },
  { id: 'MCP-A03', category: 'Authorization', severity: 'low', title: '401 challenge includes the required scope',
    ref: REF.authScope, fix: 'Add a `scope` parameter to the WWW-Authenticate challenge so clients request least privilege.' },
  { id: 'MCP-A04', category: 'Authorization', severity: 'high', title: 'Protected Resource Metadata (RFC 9728) is published',
    ref: REF.authOverview, fix: 'Serve /.well-known/oauth-protected-resource (path-aware) with `resource` and `authorization_servers`.' },
  { id: 'MCP-A05', category: 'Authorization', severity: 'high', title: 'Metadata `resource` matches this server (audience binding)',
    ref: REF.rfc9728, fix: 'Set `resource` to the canonical URI of this MCP endpoint, for example https://mcp.example.com/mcp.' },
  { id: 'MCP-A06', category: 'Authorization', severity: 'low', title: 'Metadata does not advertise offline_access',
    ref: REF.authRefresh, fix: 'Remove offline_access from scopes_supported and the WWW-Authenticate scope; refresh tokens are not a resource requirement.' },
  { id: 'MCP-A07', category: 'Authorization', severity: 'high', title: 'Authorization server metadata is discoverable',
    ref: REF.authOverview, fix: 'Publish RFC 8414 or OpenID Connect discovery metadata at the issuer named in authorization_servers.' },
  { id: 'MCP-A08', category: 'Authorization', severity: 'high', title: 'Authorization server advertises PKCE S256',
    ref: REF.securityPkce, fix: 'Include `code_challenge_methods_supported: ["S256"]`. MCP clients MUST refuse to proceed without it.' },
  { id: 'MCP-A09', category: 'Authorization', severity: 'medium', title: 'Client registration uses Client ID Metadata Documents',
    ref: REF.authOverview, fix: 'Support CIMD (`client_id_metadata_document_supported: true`). Dynamic Client Registration is deprecated in 2026-07-28.' },
  { id: 'MCP-A10', category: 'Authorization', severity: 'low', title: 'Authorization server identifies itself in responses (RFC 9207)',
    ref: REF.authIss, fix: 'Return `iss` in authorization responses and set `authorization_response_iss_parameter_supported: true`.' },
  { id: 'MCP-A11', category: 'Authorization', severity: 'high', title: 'Authorization server endpoints use HTTPS',
    ref: REF.securityComms, fix: 'Serve the issuer, authorization_endpoint and token_endpoint over HTTPS.' },
  { id: 'MCP-A12', category: 'Authorization', severity: 'medium', title: 'Authorization server `issuer` matches the advertised URL',
    ref: REF.rfc8414, fix: 'The metadata `issuer` must be identical to the issuer URL listed in authorization_servers.' },

  // ── Protocol ────────────────────────────────────────────────────────────
  { id: 'MCP-P01', category: 'Protocol', severity: 'medium', title: 'Server speaks the current protocol revision (2026-07-28)',
    ref: REF.stateless, fix: 'Migrate to 2026-07-28: implement server/discover, read Mcp-Method/Mcp-Name headers and per-request _meta; drop sessions.' },
  { id: 'MCP-P02', category: 'Protocol', severity: 'low', title: 'Server identifies itself (name and version)',
    ref: REF.stateless, fix: 'Return serverInfo with a name and version so buyers and clients can pin what they reviewed.' },
  { id: 'MCP-P03', category: 'Protocol', severity: 'medium', title: 'Unknown methods return a clean JSON-RPC error',
    ref: REF.transports, fix: 'Return error code -32601 (method not found) without stack traces or file paths.' },

  // ── Tools ───────────────────────────────────────────────────────────────
  { id: 'MCP-L01', category: 'Tools', severity: 'medium', title: 'tools/list returns valid tool definitions',
    ref: REF.tools, fix: 'Every tool needs a name, a description and an inputSchema of type "object".' },
  { id: 'MCP-L02', category: 'Tools', severity: 'low', title: 'Tool names follow the naming rules',
    ref: REF.tools, fix: 'Use 1–128 characters from A–Z, a–z, 0–9, underscore, hyphen and dot.' },
  { id: 'MCP-L03', category: 'Tools', severity: 'medium', title: 'Every tool declares safety annotations',
    ref: REF.claudeDirectory, fix: 'Set `annotations.readOnlyHint` and, for tools that change data, `destructiveHint`. Directory reviews require them.' },
  { id: 'MCP-L04', category: 'Tools', severity: 'medium', title: 'Annotations match what the tool does',
    ref: REF.tools, fix: 'A tool that creates, updates, sends or deletes must not claim readOnlyHint: true; deleting tools need destructiveHint: true.' },
  { id: 'MCP-L05', category: 'Tools', severity: 'high', title: 'No hidden or invisible characters in tool definitions',
    ref: REF.nsa, fix: 'Remove zero-width, bidirectional-control and Unicode tag characters. They can hide instructions from human reviewers.' },
  { id: 'MCP-L06', category: 'Tools', severity: 'high', title: 'No instruction-like text in tool descriptions (tool poisoning)',
    ref: REF.bestPractices, fix: 'Descriptions should describe the tool, never instruct the model to hide actions, read secrets or change other tools.' },
  { id: 'MCP-L07', category: 'Tools', severity: 'low', title: 'Tool descriptions are a reviewable length',
    ref: REF.nsa, fix: 'Keep each description under 1,000 characters. Long descriptions hide instructions and cost every user tokens.' },
  { id: 'MCP-L08', category: 'Tools', severity: 'info', title: 'Risky parameters identified for review',
    ref: REF.nsa, fix: 'Validate URL, command, path and query parameters server-side (allow-lists, no private IP ranges, no shell interpolation).' },
  { id: 'MCP-L09', category: 'Tools', severity: 'info', title: 'Input schemas reject unexpected properties',
    ref: REF.nsa, fix: 'Set `additionalProperties: false` so the server validates exactly what it expects.' },
  { id: 'MCP-L10', category: 'Tools', severity: 'medium', title: 'Tool definitions match the pinned lockfile',
    ref: REF.bestPractices, fix: 'Review every changed definition, then re-pin with --update-lock. Silent changes are how "rug-pull" attacks work.' },

  // ── Prompts & resources ─────────────────────────────────────────────────
  { id: 'MCP-S01', category: 'Prompts & resources', severity: 'high', title: 'No hidden characters in prompts or resources',
    ref: REF.nsa, fix: 'Remove zero-width, bidirectional-control and Unicode tag characters from prompt and resource names, descriptions and content.' },
  { id: 'MCP-S02', category: 'Prompts & resources', severity: 'high', title: 'No instruction-like text in prompts or resources (indirect prompt injection)',
    ref: REF.bestPractices, fix: 'Prompts and resources reach the model as context. Remove text that tells the model to ignore instructions, hide actions or read secrets; treat user-supplied resource content as untrusted.' },
  { id: 'MCP-S03', category: 'Prompts & resources', severity: 'high', title: 'Resources do not expose secrets, the whole filesystem or cloud metadata',
    ref: REF.resources, fix: 'Validate every resource URI against an allow-list of folders, never serve credential files, and require login before serving local files or internal URLs.' },

  // ── Operations ──────────────────────────────────────────────────────────
  { id: 'MCP-O01', category: 'Operations', severity: 'low', title: 'A security contact is published (security.txt)',
    ref: REF.rfc9116, fix: 'Publish /.well-known/security.txt with a Contact line. Directory terms require prompt response to security issues.' },

  // ── Active tests (only with --active and the owner's permission) ────────
  { id: 'MCP-X01', category: 'Active tests', severity: 'high', title: 'Invalid access tokens are rejected with 401',
    ref: REF.authTokenHandling, fix: 'Validate every token before processing; invalid or expired tokens MUST receive HTTP 401.' },
  { id: 'MCP-X02', category: 'Active tests', severity: 'high', title: 'Tokens issued for another resource are rejected',
    ref: REF.securityAudience, fix: 'Check the token audience claim against this server and reject anything else. Never pass client tokens upstream.' },
  { id: 'MCP-X03', category: 'Active tests', severity: 'medium', title: 'Requests from untrusted Origins are refused',
    ref: REF.transports, fix: 'Validate the Origin header and return 403 for origins you do not trust (prevents DNS rebinding).' },
  { id: 'MCP-X04', category: 'Active tests', severity: 'medium', title: 'Malformed input does not leak internals',
    ref: REF.nsa, fix: 'Return a JSON-RPC parse error (-32700) or 400 without stack traces, file paths or framework versions.' },

  // ── Repository (static, with --repo) ────────────────────────────────────
  { id: 'MCP-R01', category: 'Repository', severity: 'high', title: 'No secrets committed to the repository',
    ref: REF.nsa, fix: 'Remove the secret, rotate it now, and load credentials from the environment or a secrets manager.' },
  { id: 'MCP-R02', category: 'Repository', severity: 'medium', title: 'Dependencies are locked and pinned',
    ref: REF.nsa, fix: 'Commit a lockfile and avoid open ranges (^, ~, *, latest) for direct dependencies of a security-sensitive server.' },
  { id: 'MCP-R03', category: 'Repository', severity: 'medium', title: 'No install-time scripts',
    ref: REF.nsa, fix: 'Remove preinstall/install/postinstall scripts; they run on every user\'s machine at install time.' },
  { id: 'MCP-R04', category: 'Repository', severity: 'low', title: 'A security policy (SECURITY.md) exists',
    ref: REF.claudeDirectory, fix: 'Add SECURITY.md explaining how to report a vulnerability and how fast you respond.' },
  { id: 'MCP-R05', category: 'Repository', severity: 'medium', title: 'No .env file committed',
    ref: REF.nsa, fix: 'Delete .env from the repository, add it to .gitignore and rotate anything it contained.' },
];

const LOCAL_REF = {
  cursorSecrets: 'https://cursor.com/docs/mcp#config-interpolation',
  vscodeInputs: 'https://code.visualstudio.com/docs/copilot/reference/mcp-configuration',
  inspectorCve: 'https://www.oligo.security/blog/critical-rce-vulnerability-in-anthropic-mcp-inspector-cve-2025-49596',
  rulesBackdoor: 'https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents',
  skills: 'https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-skill-supply-chain-attacks-20260624-csa/',
};

// Checks for `mcpready local` (the AI tools on this computer).
CHECKS.push(
  { id: 'MCP-C01', category: 'Configs', severity: 'high', title: 'No plaintext secrets in MCP configs',
    ref: LOCAL_REF.cursorSecrets, fix: 'Replace the literal value with a reference your client expands (shown per finding) and rotate the exposed secret.' },
  { id: 'MCP-C02', category: 'Configs', severity: 'high', title: 'No secrets in project configs committed to git',
    ref: LOCAL_REF.vscodeInputs, fix: 'Rotate the secret now: it is in your git history. Then use a variable reference and keep the value out of the repository.' },
  { id: 'MCP-C03', category: 'Configs', severity: 'high', title: 'Remote servers use HTTPS',
    ref: REF.securityComms, fix: 'Change http:// to https:// for any server that is not on this computer.' },
  { id: 'MCP-C04', category: 'Configs', severity: 'high', title: 'Server URLs avoid cloud-metadata and link-local addresses',
    ref: REF.bestPractices, fix: 'Point servers at a named HTTPS host. Addresses like 169.254.169.254 can expose cloud credentials.' },
  { id: 'MCP-C05', category: 'Configs', severity: 'high', title: 'No known-vulnerable or malicious MCP packages',
    ref: 'https://osv.dev', fix: 'Upgrade to the fixed version shown, or remove the package and rotate anything it could reach.' },
  { id: 'MCP-C06', category: 'Configs', severity: 'medium', title: 'Launched packages are pinned to a version',
    ref: REF.nsa, fix: 'Pin an exact version (npx -y pkg@1.2.3, uvx pkg==1.2.3, image:tag or @sha256) so an update cannot change what runs.' },
  { id: 'MCP-C07', category: 'Configs', severity: 'medium', title: 'Config files holding secrets are private to you',
    ref: REF.nsa, fix: 'Run chmod 600 on the file so other accounts on this computer cannot read it.' },
  { id: 'MCP-C08', category: 'Configs', severity: 'medium', title: 'Tool calls are not auto-approved',
    ref: REF.bestPractices, fix: 'Remove trust: true / autoApprove / alwaysAllow so the client asks before a tool acts.' },
  { id: 'MCP-N01', category: 'Listeners', severity: 'high', title: 'No MCP server is reachable from your network without login',
    ref: LOCAL_REF.inspectorCve, fix: 'Bind local servers to 127.0.0.1, not 0.0.0.0, and require a token. Stop dev tools like MCP Inspector when not in use.' },
  { id: 'MCP-K01', category: 'Skills', severity: 'high', title: 'Skills contain no hidden characters',
    ref: LOCAL_REF.skills, fix: 'Remove the skill or the invisible characters; they can hide instructions from you but not from the model.' },
  { id: 'MCP-K02', category: 'Skills', severity: 'high', title: 'Skills contain no hidden instructions or risky commands',
    ref: LOCAL_REF.skills, fix: 'Read the flagged lines. Remove skills that pipe downloads into a shell, read credential files or tell the model to hide actions.' },
  { id: 'MCP-K03', category: 'Rule files', severity: 'high', title: 'AI rule and instruction files contain no hidden characters',
    ref: LOCAL_REF.rulesBackdoor, fix: 'Delete the invisible characters (or the file) and review the last commits that touched it. Rule files are read on every request, so hidden text steers every answer.' },
  { id: 'MCP-K04', category: 'Rule files', severity: 'high', title: 'AI rule and instruction files contain no hidden instructions or risky commands',
    ref: LOCAL_REF.rulesBackdoor, fix: 'Read the flagged lines and remove anything that tells the assistant to hide actions, ignore instructions, read secrets or run downloaded code. Review rule files like code.' },
);

export const CHECK_BY_ID = Object.fromEntries(CHECKS.map((c) => [c.id, c]));
export const CATEGORY_ORDER = ['Configs', 'Listeners', 'Skills', 'Rule files', 'Transport', 'Authorization', 'Protocol', 'Tools', 'Prompts & resources', 'Operations', 'Active tests', 'Repository'];
export const SEVERITY_WEIGHT = { high: 10, medium: 5, low: 2, info: 0 };
