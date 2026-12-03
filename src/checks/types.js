// What kind of problem a check finds. A leaked credential and a missing
// security.txt are both "findings", but they are not the same kind of risk,
// and the grade and the reports keep them apart.
//
//   vulnerability  a weakness someone could use against the server or its users now
//   conformance    breaks an MCP or OAuth requirement that clients, buyers and directories rely on
//   hardening      recommended practice: reduces risk or makes review easier, not a hole by itself

export const TYPES = {
  vulnerability: {
    label: 'Vulnerability', plural: 'vulnerabilities', weight: 1,
    description: 'A weakness someone could use against the server or its users now.',
  },
  conformance: {
    label: 'Conformance gap', plural: 'conformance gaps', weight: 0.6,
    description: 'Breaks an MCP or OAuth requirement that clients, buyers and directories rely on.',
  },
  hardening: {
    label: 'Hardening', plural: 'hardening recommendations', weight: 0.3,
    description: 'Recommended practice that reduces risk or makes review easier; not a vulnerability by itself.',
  },
};

export const TYPE_ORDER = ['vulnerability', 'conformance', 'hardening'];

export const TYPE_BY_ID = {
  // Transport
  'MCP-T01': 'vulnerability', // tokens and data in clear text
  'MCP-T02': 'hardening',
  // Authorization
  'MCP-A01': 'vulnerability', // anyone can call tools that change data
  'MCP-A02': 'conformance',
  'MCP-A03': 'conformance',
  'MCP-A04': 'conformance',
  'MCP-A05': 'vulnerability', // tokens not bound to this server
  'MCP-A06': 'conformance',
  'MCP-A07': 'conformance',
  'MCP-A08': 'vulnerability', // authorization codes can be intercepted
  'MCP-A09': 'conformance',
  'MCP-A10': 'conformance',
  'MCP-A11': 'vulnerability', // credentials over plain HTTP
  'MCP-A12': 'conformance',
  // Protocol
  'MCP-P01': 'conformance',
  'MCP-P02': 'conformance',
  'MCP-P03': 'vulnerability', // error responses leak internals
  // Tools
  'MCP-L01': 'conformance',
  'MCP-L02': 'conformance',
  'MCP-L03': 'hardening',
  'MCP-L04': 'hardening',
  'MCP-L05': 'vulnerability', // hidden instructions
  'MCP-L06': 'vulnerability', // tool poisoning
  'MCP-L07': 'hardening',
  'MCP-L08': 'hardening',
  'MCP-L09': 'hardening',
  'MCP-L10': 'vulnerability', // unreviewed change to what the model is told
  // Prompts & resources
  'MCP-S01': 'vulnerability', // hidden instructions
  'MCP-S02': 'vulnerability', // indirect prompt injection
  'MCP-S03': 'vulnerability', // secrets or metadata readable through resources
  // Operations
  'MCP-O01': 'hardening',
  // Active tests
  'MCP-X01': 'vulnerability',
  'MCP-X02': 'vulnerability',
  'MCP-X03': 'vulnerability',
  'MCP-X04': 'vulnerability',
  // Repository
  'MCP-R01': 'vulnerability',
  'MCP-R02': 'hardening',
  'MCP-R03': 'hardening',
  'MCP-R04': 'hardening',
  'MCP-R05': 'vulnerability',
  // This computer
  'MCP-C01': 'vulnerability',
  'MCP-C02': 'vulnerability',
  'MCP-C03': 'vulnerability',
  'MCP-C04': 'vulnerability',
  'MCP-C05': 'vulnerability',
  'MCP-C06': 'hardening',
  'MCP-C07': 'vulnerability',
  'MCP-C08': 'vulnerability',
  'MCP-N01': 'vulnerability',
  'MCP-K01': 'vulnerability',
  'MCP-K02': 'vulnerability',
  'MCP-K03': 'vulnerability', // rules file backdoor
  'MCP-K04': 'vulnerability',
};
