const crypto = require('crypto');

function decodeKey(value) {
  if (!value) return crypto.randomBytes(32);
  if (/^[a-fA-F0-9]{64}$/.test(value)) return Buffer.from(value, 'hex');
  const normalized = value.replace(/=+$/, '');
  const key = Buffer.from(value, 'base64');
  if (key.length !== 32 || key.toString('base64').replace(/=+$/, '') !== normalized) throw new Error('KEYROOM_TOKEN_VAULT_KEY must be 32 bytes encoded as base64 or 64 hexadecimal characters.');
  return key;
}

class TokenVault {
  constructor(value = process.env.KEYROOM_TOKEN_VAULT_KEY) {
    const master = decodeKey(value);
    this.encryptionKey = crypto.createHmac('sha256', master).update('githubaccess-brokerxom token encryption').digest();
    this.fingerprintKey = crypto.createHmac('sha256', master).update('githubaccess-brokerxom token fingerprint').digest();
    master.fill(0);
  }
  seal(token, context) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.encryptionKey, iv);
    cipher.setAAD(Buffer.from(context, 'utf8'));
    const data = Buffer.concat([cipher.update(String(token), 'utf8'), cipher.final()]);
    return { version: 1, iv, tag: cipher.getAuthTag(), data };
  }
  open(record, context) {
    if (!record || record.version !== 1) throw new Error('Invalid token vault record.');
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.encryptionKey, record.iv);
    decipher.setAAD(Buffer.from(context, 'utf8'));
    decipher.setAuthTag(record.tag);
    return Buffer.concat([decipher.update(record.data), decipher.final()]).toString('utf8');
  }
  fingerprint(token) {
    return crypto.createHmac('sha256', this.fingerprintKey).update(String(token)).digest('hex').slice(0, 20);
  }
}

function wipe(record) {
  if (!record) return;
  if (Buffer.isBuffer(record.iv)) record.iv.fill(0);
  if (Buffer.isBuffer(record.tag)) record.tag.fill(0);
  if (Buffer.isBuffer(record.data)) record.data.fill(0);
}

module.exports = { TokenVault, wipe };
