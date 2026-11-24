import { CHECK_BY_ID } from './checks/registry.js';
import { MAPPING } from './checks/frameworks.js';
import { TYPE_BY_ID } from './checks/types.js';

// Collects one result per check.
// status: pass | warn | fail | info | skip   (plus "accepted", set by a policy)
export class Results {
  constructor() {
    this.items = [];
  }

  // evidence: short factual lines describing what was observed
  // (request sent, status received, field values) for a security reviewer.
  add(id, status, message, { details = [], locations = [], evidence = [] } = {}) {
    const def = CHECK_BY_ID[id];
    if (!def) throw new Error(`Unknown check id ${id}`);
    // info-severity checks never fail the scan; downgrade to info.
    const finalStatus = def.severity === 'info' && (status === 'fail' || status === 'warn') ? 'info' : status;
    this.items.push({ id, status: finalStatus, message, details, locations, evidence, ...pick(def) });
  }

  has(id) {
    return this.items.some((r) => r.id === id);
  }
}

function pick(def) {
  const m = MAPPING[def.id] || {};
  return {
    title: def.title, category: def.category, severity: def.severity, type: TYPE_BY_ID[def.id] || 'conformance', ref: def.ref, fix: def.fix,
    confidence: m.confidence || 'medium',
    frameworks: { owasp: m.owasp || [], nsa: m.nsa || [], nist: m.nist || [] },
    limits: m.limits || null,
  };
}
