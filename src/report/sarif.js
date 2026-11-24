import { CHECKS } from '../checks/registry.js';
import { VERSION } from '../version.js';

import { MAPPING } from '../checks/frameworks.js';
import { TYPE_BY_ID } from '../checks/types.js';

const LEVEL = { fail: 'error', warn: 'warning', info: 'note', accepted: 'warning' };
// GitHub ranks alerts by security-severity. Only vulnerabilities reach "high";
// conformance gaps and hardening advice rank lower, as they should.
const SECURITY_SEVERITY = {
  vulnerability: { high: '8.0', medium: '5.5', low: '3.0', info: '1.0' },
  conformance: { high: '5.0', medium: '4.0', low: '2.0', info: '1.0' },
  hardening: { high: '3.0', medium: '2.0', low: '1.0', info: '0.5' },
};
// A failed hardening check is advice, not an error.
const levelFor = (r) => (r.status === 'fail' && r.type === 'hardening' ? 'note' : r.status === 'fail' && r.type === 'conformance' ? 'warning' : LEVEL[r.status]);

// SARIF 2.1.0 for GitHub code scanning. Findings with a file location
// (repository checks) point at that file; server findings point at the
// file given by --sarif-path (default: mcp-tools.lock.json).
export function renderSarif(report, { anchorPath = 'mcp-tools.lock.json' } = {}) {
  const rules = CHECKS.map((c) => ({
    id: c.id,
    name: c.id.replace(/-/g, ''),
    shortDescription: { text: c.title },
    fullDescription: { text: c.fix },
    helpUri: c.ref,
    help: { text: `${c.fix}\n\nReference: ${c.ref}`, markdown: `${c.fix}\n\n[Reference](${c.ref})` },
    properties: {
      category: c.category,
      tags: ['security', 'mcp', c.category.toLowerCase(), TYPE_BY_ID[c.id] || 'conformance', ...(MAPPING[c.id]?.owasp || []).map((o) => `owasp-${o.toLowerCase()}`), ...(MAPPING[c.id]?.nist || []).map((n) => `nist-${n.toLowerCase()}`)],
      precision: { high: 'high', medium: 'medium', low: 'low' }[MAPPING[c.id]?.confidence || 'medium'],
      'security-severity': SECURITY_SEVERITY[TYPE_BY_ID[c.id] || 'conformance'][c.severity],
    },
    defaultConfiguration: { level: c.severity === 'high' ? 'error' : c.severity === 'info' ? 'note' : 'warning' },
  }));

  const results = [];
  for (const r of report.results) {
    if (!LEVEL[r.status]) continue;
    const locs = r.locations?.length
      ? r.locations.map((l) => ({ physicalLocation: { artifactLocation: { uri: l.file }, region: { startLine: l.line } } }))
      : [{ physicalLocation: { artifactLocation: { uri: anchorPath }, region: { startLine: 1 } } }];
    const detail = r.details.length ? `\n${r.details.slice(0, 10).map((d) => `- ${d}`).join('\n')}` : '';
    results.push({
      ruleId: r.id,
      level: levelFor(r),
      message: { text: `${r.message}${report.meta.target ? ` [${report.meta.target}]` : ''}${detail}` },
      locations: locs,
      partialFingerprints: { 'mcpready/v1': `${r.id}:${report.meta.target || report.meta.repo}` },
      ...(r.status === 'accepted' ? { suppressions: [{ kind: 'external', status: 'accepted', justification: `${r.acceptance.reason} (owner ${r.acceptance.owner}, expires ${r.acceptance.expires})` }] } : {}),
      properties: { confidence: r.confidence, type: r.type, severity: r.severity },
    });
  }

  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'mcpready', version: VERSION, informationUri: 'https://github.com/mkaneria6/mcp-readiness', rules } },
      results,
      invocations: [{ executionSuccessful: true, startTimeUtc: report.meta.startedAt, endTimeUtc: report.meta.finishedAt }],
    }],
  }, null, 2);
}
