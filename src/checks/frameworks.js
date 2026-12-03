// Traceable mappings from each check to the frameworks security reviewers
// ask about. A mapping means "this check produces evidence relevant to
// that requirement", never "passing this check satisfies it".
//
// Sources (read November 2026):
// - OWASP MCP Top 10, 2025 beta: https://owasp.org/www-project-mcp-top-10/
// - NSA CSI "Model Context Protocol (MCP): Security Design Considerations for
//   AI-Driven Automation", PP-26-1834, May 2026, Ver. 1.0 (section headings quoted exactly)
// - NIST SP 800-53 Rev. 5 control catalogue

export const OWASP_MCP = {
  version: '2025 (beta)',
  url: 'https://owasp.org/www-project-mcp-top-10/',
  items: {
    MCP01: 'Token Mismanagement & Secret Exposure',
    MCP02: 'Privilege Escalation via Scope Creep',
    MCP03: 'Tool Poisoning',
    MCP04: 'Software Supply Chain Attacks & Dependency Tampering',
    MCP05: 'Command Injection & Execution',
    MCP06: 'Prompt Injection via Contextual Payloads',
    MCP07: 'Insufficient Authentication & Authorization',
    MCP08: 'Lack of Audit and Telemetry',
    MCP09: 'Shadow MCP Servers',
    MCP10: 'Context Injection & Over-Sharing',
  },
};

export const NSA_CSI = {
  title: 'Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation',
  id: 'PP-26-1834 (May 2026, Ver. 1.0)',
  url: 'https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf',
};

export const NIST = {
  version: 'SP 800-53 Rev. 5',
  url: 'https://csrc.nist.gov/projects/cprt/catalog#/cprt/framework/version/SP_800_53_5_1_1/home',
  controls: {
    'AC-3': 'Access Enforcement',
    'AC-6': 'Least Privilege',
    'AC-14': 'Permitted Actions Without Identification or Authentication',
    'CM-2': 'Baseline Configuration',
    'CM-3': 'Configuration Change Control',
    'CM-8': 'System Component Inventory',
    'IA-5(6)': 'Authenticator Management | Protection of Authenticators',
    'IA-5(7)': 'Authenticator Management | No Embedded Unencrypted Static Authenticators',
    'IA-8': 'Identification and Authentication (Non-organizational Users)',
    'RA-5': 'Vulnerability Monitoring and Scanning',
    'RA-5(11)': 'Vulnerability Monitoring and Scanning | Public Disclosure Program',
    'SC-7': 'Boundary Protection',
    'SC-8': 'Transmission Confidentiality and Integrity',
    'SC-23': 'Session Authenticity',
    'SI-2': 'Flaw Remediation',
    'SI-3': 'Malicious Code Protection',
    'SI-7': 'Software, Firmware, and Information Integrity',
    'SI-10': 'Information Input Validation',
    'SI-11': 'Error Handling',
    'SR-3': 'Supply Chain Controls and Processes',
  },
};

// NSA headings, quoted exactly from the CSI.
const N = {
  access: 'Access control',
  serial: 'Insecure context or data serialization',
  approval: 'Poor approval workflows',
  token: 'Token or session security',
  misconfig: 'Misconfigurations and poor implementation',
  inconsistent: 'Inconsistent behaviors',
  supported: 'Choose supported MCP projects when possible',
  boundaries: 'Design for boundaries',
  validate: 'Validate parameters',
  sandbox: 'Constrain and sandbox tool execution',
  sign: 'Sign and verify MCP messages',
  patch: 'Track and patch MCP related vulnerabilities',
  scanNet: 'Scan local network for open or vulnerable MCP servers',
};

// confidence: how sure a positive result is.
//   high   = deterministic observation (a header, a status code, a field)
//   medium = pattern or heuristic; a person should confirm
//   low    = a pointer for manual review
// limits: what the check cannot tell you (shown in reports).
export const MAPPING = {
  'MCP-T01': { owasp: ['MCP01'], nsa: [N.sign, N.token], nist: ['SC-8'], confidence: 'high' },
  'MCP-T02': { owasp: [], nsa: [N.sign], nist: ['SC-8'], confidence: 'high' },
  'MCP-A01': { owasp: ['MCP07'], nsa: [N.access, N.scanNet], nist: ['AC-14', 'AC-3'], confidence: 'medium', limits: 'Judges "can change data" from tool annotations and names; it does not call the tools.' },
  'MCP-A02': { owasp: ['MCP07'], nsa: [N.access, N.token], nist: ['IA-8'], confidence: 'high' },
  'MCP-A03': { owasp: ['MCP02'], nsa: [N.access], nist: ['AC-6'], confidence: 'high' },
  'MCP-A04': { owasp: ['MCP07'], nsa: [N.access], nist: ['IA-8'], confidence: 'high' },
  'MCP-A05': { owasp: ['MCP07', 'MCP01'], nsa: [N.token], nist: ['SC-23', 'AC-3'], confidence: 'high', limits: 'Checks the advertised resource only. Proof that tokens for other resources are refused needs --active --foreign-token (MCP-X02).' },
  'MCP-A06': { owasp: ['MCP02'], nsa: [N.token], nist: ['AC-6'], confidence: 'high' },
  'MCP-A07': { owasp: ['MCP07'], nsa: [N.access], nist: ['IA-8'], confidence: 'high' },
  'MCP-A08': { owasp: ['MCP07'], nsa: [N.token], nist: ['SC-23'], confidence: 'high', limits: 'Reads the authorization server\'s advertised methods; it does not run a login flow.' },
  'MCP-A09': { owasp: ['MCP07'], nsa: [N.access], nist: ['IA-8'], confidence: 'high' },
  'MCP-A10': { owasp: ['MCP07'], nsa: [N.token], nist: ['SC-23'], confidence: 'high' },
  'MCP-A11': { owasp: ['MCP01'], nsa: [N.sign], nist: ['SC-8'], confidence: 'high' },
  'MCP-A12': { owasp: ['MCP07'], nsa: [N.misconfig], nist: ['IA-8'], confidence: 'high' },
  'MCP-P01': { owasp: [], nsa: [N.inconsistent], nist: [], confidence: 'high' },
  'MCP-P02': { owasp: [], nsa: [N.patch], nist: ['CM-8'], confidence: 'high' },
  'MCP-P03': { owasp: [], nsa: [N.misconfig], nist: ['SI-11'], confidence: 'high' },
  'MCP-L01': { owasp: [], nsa: [N.validate], nist: ['SI-10'], confidence: 'high' },
  'MCP-L02': { owasp: [], nsa: [N.inconsistent], nist: [], confidence: 'high' },
  'MCP-L03': { owasp: ['MCP02'], nsa: [N.approval], nist: ['AC-6'], confidence: 'high' },
  'MCP-L04': { owasp: ['MCP02', 'MCP03'], nsa: [N.approval], nist: ['AC-6'], confidence: 'medium', limits: 'Compares annotations with words in the tool name and description; it does not observe what the tool does.' },
  'MCP-L05': { owasp: ['MCP03', 'MCP06'], nsa: [N.serial], nist: ['SI-10'], confidence: 'high' },
  'MCP-L06': { owasp: ['MCP03', 'MCP06'], nsa: [N.serial, N.boundaries], nist: ['SI-10'], confidence: 'medium', limits: 'Matches known poisoning phrasing; a reworded instruction can evade it.' },
  'MCP-L07': { owasp: ['MCP03'], nsa: [N.serial], nist: [], confidence: 'high' },
  'MCP-L08': { owasp: ['MCP05'], nsa: [N.validate, N.sandbox], nist: ['SI-10'], confidence: 'low', limits: 'Flags parameter names for review; server-side validation is not tested.' },
  'MCP-L09': { owasp: ['MCP05'], nsa: [N.validate], nist: ['SI-10'], confidence: 'high', limits: 'Reads the declared schema; whether the server enforces it is not tested.' },
  'MCP-L10': { owasp: ['MCP03', 'MCP04'], nsa: [N.boundaries], nist: ['CM-3', 'SI-7'], confidence: 'high' },
  'MCP-S01': { owasp: ['MCP03', 'MCP06'], nsa: [N.serial], nist: ['SI-10'], confidence: 'high' },
  'MCP-S02': { owasp: ['MCP06', 'MCP03'], nsa: [N.serial, N.boundaries], nist: ['SI-10'], confidence: 'medium', limits: 'Matches known injection phrasing in listed prompts and up to 20 resources; reworded text and content behind templates are not covered.' },
  'MCP-S03': { owasp: ['MCP10', 'MCP01'], nsa: [N.access, N.boundaries], nist: ['AC-3', 'AC-6'], confidence: 'medium', limits: 'Reads the advertised URIs; whether the server refuses paths outside them (traversal) is not tested.' },
  'MCP-O01': { owasp: [], nsa: [N.patch], nist: ['RA-5(11)'], confidence: 'high' },
  'MCP-X01': { owasp: ['MCP07'], nsa: [N.token], nist: ['AC-3', 'SC-23'], confidence: 'high', limits: 'Sends one made-up token; expired or revoked real tokens are not tested.' },
  'MCP-X02': { owasp: ['MCP07', 'MCP01'], nsa: [N.token, N.access], nist: ['AC-3', 'SC-23'], confidence: 'high' },
  'MCP-X03': { owasp: ['MCP07'], nsa: [N.scanNet], nist: ['SC-7'], confidence: 'high' },
  'MCP-X04': { owasp: [], nsa: [N.validate, N.misconfig], nist: ['SI-10', 'SI-11'], confidence: 'high' },
  'MCP-R01': { owasp: ['MCP01'], nsa: [N.misconfig], nist: ['IA-5(7)'], confidence: 'medium', limits: 'Pattern-based; git history before the current commit is not scanned.' },
  'MCP-R02': { owasp: ['MCP04'], nsa: [N.supported, N.patch], nist: ['SR-3', 'CM-2'], confidence: 'high' },
  'MCP-R03': { owasp: ['MCP04'], nsa: [N.supported], nist: ['SR-3'], confidence: 'high' },
  'MCP-R04': { owasp: [], nsa: [N.patch], nist: ['RA-5(11)'], confidence: 'high' },
  'MCP-R05': { owasp: ['MCP01'], nsa: [N.misconfig], nist: ['IA-5(7)'], confidence: 'high' },
  'MCP-C01': { owasp: ['MCP01'], nsa: [N.misconfig], nist: ['IA-5(7)'], confidence: 'medium', limits: 'Known token formats are certain; "high-entropy value" findings are a guess a person should confirm.' },
  'MCP-C02': { owasp: ['MCP01'], nsa: [N.misconfig], nist: ['IA-5(7)'], confidence: 'high' },
  'MCP-C03': { owasp: ['MCP01'], nsa: [N.sign], nist: ['SC-8'], confidence: 'high' },
  'MCP-C04': { owasp: ['MCP05'], nsa: [N.boundaries], nist: ['SC-7'], confidence: 'high' },
  'MCP-C05': { owasp: ['MCP04'], nsa: [N.patch], nist: ['SI-2', 'RA-5'], confidence: 'high', limits: 'Covers the advisories bundled with this version, not every published vulnerability.' },
  'MCP-C06': { owasp: ['MCP04'], nsa: [N.supported], nist: ['CM-2', 'SR-3'], confidence: 'high' },
  'MCP-C07': { owasp: ['MCP01'], nsa: [N.misconfig], nist: ['IA-5(6)'], confidence: 'high' },
  'MCP-C08': { owasp: ['MCP02'], nsa: [N.approval], nist: ['AC-6'], confidence: 'high' },
  'MCP-N01': { owasp: ['MCP09', 'MCP07'], nsa: [N.scanNet], nist: ['CM-8', 'SC-7'], confidence: 'medium', limits: 'Probes common ports on this computer\'s own addresses; a firewall may block other devices even when this check sees the port.' },
  'MCP-K01': { owasp: ['MCP03', 'MCP06'], nsa: [N.serial], nist: ['SI-10'], confidence: 'high' },
  'MCP-K02': { owasp: ['MCP03', 'MCP04', 'MCP06'], nsa: [N.serial, N.sandbox], nist: ['SI-3'], confidence: 'medium', limits: 'Pattern-based; obfuscated scripts can evade it.' },
  'MCP-K03': { owasp: ['MCP03', 'MCP06'], nsa: [N.serial], nist: ['SI-10', 'SI-7'], confidence: 'high' },
  'MCP-K04': { owasp: ['MCP06', 'MCP04'], nsa: [N.serial, N.boundaries], nist: ['SI-3', 'CM-3'], confidence: 'medium', limits: 'Pattern-based; a reworded instruction can evade it, and ordinary install commands are flagged for review only.' },
};

// OWASP categories no automated check here can assess, with the reason.
export const OWASP_GAPS = {
  MCP08: 'Audit logging happens inside your server and infrastructure; a scan from outside cannot see it.',
};
