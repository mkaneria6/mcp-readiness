// Deployment profiles. The same server can be fine as a public documentation
// endpoint and unacceptable as a gateway to customer data, so a scan says
// which deployment it was judged against, and which checks did not apply.
//
// A profile only changes how results are read: it never runs extra traffic.

export const PROFILES = {
  standard: {
    title: 'Standard',
    description: 'No deployment assumptions. Every check applies as written.',
  },
  public: {
    title: 'Public, read-only',
    description: 'Open to anyone. Serves no user or company data and cannot change anything.',
  },
  internal: {
    title: 'Internal',
    description: 'Reachable only on the company network or through a gateway, used by employees.',
  },
  enterprise: {
    title: 'Enterprise data',
    description: 'Handles customer, user or company data. Authentication is required.',
  },
  dev: {
    title: 'Local development',
    description: 'Runs on a developer machine for testing. Not deployed.',
  },
};

// Plain-language description of each rule, for `mcpready profiles` and reports.
const SUMMARY = {
  standard: [],
  public: ['Open access is expected; tools that can change data still fail MCP-A01.', 'OAuth and token checks do not apply when the server has no OAuth.'],
  internal: ['No public security contact needed (MCP-O01).', 'Client ID Metadata Documents not required (MCP-A09).'],
  enterprise: ['Authentication is required: an open server fails MCP-A01 at high severity.', 'HSTS, a security contact and tool safety labels count as medium severity.'],
  dev: ['Transport, contact and authentication checks do not apply until the server is hosted.', 'Tool and protocol checks still apply.'],
};

export function describeProfile(name) {
  return SUMMARY[name] || [];
}

const OAUTH_DETAIL = ['MCP-A02', 'MCP-A03', 'MCP-A04', 'MCP-A05', 'MCP-A06', 'MCP-A07', 'MCP-A08', 'MCP-A09', 'MCP-A10', 'MCP-A11', 'MCP-A12'];

// Each rule: { id(s), when(result) → bool, then: 'na' | { severity, status, message } }
const RULES = {
  public: [
    { ids: OAUTH_DETAIL, when: (r) => r.status === 'skip', na: 'A public server does not need OAuth.' },
    { ids: ['MCP-X01', 'MCP-X02'], when: (r) => r.status === 'skip', na: 'A public server does not use access tokens.' },
    { ids: ['MCP-A01'], when: (r) => r.status === 'warn' && !r.details.length,
      set: { status: 'pass', message: 'Server accepts requests with no credentials, as expected for a public server, and every tool is labelled read-only.' } },
    { ids: ['MCP-A01'], when: (r) => r.status === 'fail',
      set: { message: (r) => `${r.message} The public profile assumes nothing can change, so these tools need authentication or must be removed.` } },
  ],
  internal: [
    { ids: ['MCP-O01'], when: () => true, na: 'Internal servers report security issues through internal channels.' },
    { ids: ['MCP-A09'], when: () => true, na: 'Internal deployments usually pre-register their clients.' },
  ],
  enterprise: [
    { ids: ['MCP-A01'], when: (r) => r.status === 'warn' || r.status === 'fail',
      set: { status: 'fail', severity: 'high', message: (r) => `The enterprise profile requires authentication, but the server answered without credentials. ${r.message}` } },
    { ids: ['MCP-T02', 'MCP-O01', 'MCP-L03'], when: () => true, set: { severity: 'medium' } },
  ],
  dev: [
    { ids: ['MCP-T01', 'MCP-T02', 'MCP-O01'], when: () => true, na: 'Not deployed: transport and contact checks apply once the server is hosted.' },
    { ids: ['MCP-A01'], when: () => true, na: 'A local development server may run without authentication.' },
    { ids: OAUTH_DETAIL, when: (r) => r.status === 'skip', na: 'Not deployed: OAuth checks apply once the server is hosted.' },
  ],
};

export function isProfile(name) {
  return Object.hasOwn(PROFILES, name);
}

// Applies a profile to a report in place.
export function applyProfile(report, name = 'standard') {
  if (!isProfile(name)) throw new Error(`Unknown profile "${name}". Choose one of: ${Object.keys(PROFILES).join(', ')}.`);
  const changed = [];
  for (const rule of RULES[name] || []) {
    for (const r of report.results) {
      if (!rule.ids.includes(r.id) || !rule.when(r)) continue;
      if (rule.na) {
        if (r.notApplicable) continue;
        r.profileChange = { from: { status: r.status, severity: r.severity, message: r.message } };
        r.notApplicable = rule.na;
        r.status = 'skip';
        r.message = `Not applicable to the ${PROFILES[name].title.toLowerCase()} profile: ${rule.na}`;
      } else {
        const before = { status: r.status, severity: r.severity, message: r.message };
        if (rule.set.status) r.status = rule.set.status;
        if (rule.set.severity) r.severity = rule.set.severity;
        if (rule.set.message) r.message = typeof rule.set.message === 'function' ? rule.set.message({ ...r, ...before }) : rule.set.message;
        r.profileChange = { from: before };
      }
      changed.push(r.id);
    }
  }
  report.meta.profile = { name, ...PROFILES[name], adjusted: [...new Set(changed)] };
  return report;
}
