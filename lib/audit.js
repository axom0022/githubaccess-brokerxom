const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { now, random } = require('./util');

class AuditLog {
  constructor(file = process.env.KEYROOM_AUDIT_LOG || '') {
    this.entries = [];
    this.file = file;
    this.lastHash = '0'.repeat(64);
    if (this.file) {
      fs.mkdirSync(path.dirname(path.resolve(this.file)), { recursive: true, mode: 0o700 });
      try {
        fs.chmodSync(this.file, 0o600);
      } catch {}
    }
  }
  clean(value, depth = 0) {
    if (depth > 2 || value === null || value === undefined) return undefined;
    if (typeof value === 'number' || typeof value === 'boolean') return value;
    if (typeof value === 'string') return value.slice(0, 500);
    if (Array.isArray(value)) return value.slice(0, 30).map(item => this.clean(item, depth + 1)).filter(item => item !== undefined);
    if (typeof value === 'object') {
      const result = {};
      for (const [key, item] of Object.entries(value)) {
        if (/token|secret|password|authorization|cookie|credential|private/i.test(key)) continue;
        const cleaned = this.clean(item, depth + 1);
        if (cleaned !== undefined) result[key] = cleaned;
      }
      return result;
    }
    return undefined;
  }
  add(action, details = {}) {
    const event = {
      id: random(12),
      time: now(),
      action,
      ...this.clean(details)
    };
    const payload = JSON.stringify(event);
    const previous = this.lastHash;
    const hash = crypto.createHash('sha256').update(previous + '\n' + payload).digest('hex');
    const entry = { ...event, previous, hash };
    this.entries.push(entry);
    if (this.entries.length > 5000) this.entries.splice(0, this.entries.length - 5000);
    this.lastHash = hash;
    if (this.file) {
      try {
        fs.appendFileSync(this.file, JSON.stringify(entry) + '\n', { mode: 0o600 });
      } catch {}
    }
    return entry;
  }
  list(owner, offset = 0, limit = 50) {
    const selected = this.entries.filter(entry => entry.owner === owner).slice().reverse();
    return {
      entries: selected.slice(offset, offset + limit),
      total: selected.length
    };
  }
}

module.exports = { AuditLog };