import { CHECK_BY_ID } from './checks/registry.js';

// Collects one result per check. status: pass | warn | fail | info | skip
export class Results {
  constructor() {
    this.items = [];
  }

  add(id, status, message, { details = [], locations = [] } = {}) {
    const def = CHECK_BY_ID[id];
    if (!def) throw new Error(`Unknown check id ${id}`);
    // info-severity checks never fail the scan; downgrade to info.
    const finalStatus = def.severity === 'info' && (status === 'fail' || status === 'warn') ? 'info' : status;
    this.items.push({ id, status: finalStatus, message, details, locations, ...pick(def) });
  }

  has(id) {
    return this.items.some((r) => r.id === id);
  }
}

function pick(def) {
  return { title: def.title, category: def.category, severity: def.severity, ref: def.ref, fix: def.fix };
}
