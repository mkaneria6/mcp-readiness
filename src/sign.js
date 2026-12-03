// Ed25519 signatures for reports, assessments and fleet reports.
//
// The SHA-256 fingerprint already proves a file was not edited. A signature
// adds who: only the holder of the private key can produce it, and anyone
// with the matching public key can check it. node:crypto only, no
// dependencies, no network.
//
// What is signed is a small canonical statement that names the document's
// kind and fingerprint, the signing time and the signer, so none of them can
// be swapped afterwards. The signature sits beside the content (doc.signature)
// and is never part of the fingerprint itself.

import { generateKeyPairSync, createPrivateKey, createPublicKey, createHash, sign, verify } from 'node:crypto';
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import { stableStringify } from './lock.js';

const SIG_VERSION = 'mcpready-signature-v1';

const asPublic = (k) => (k?.type === 'public' ? k : createPublicKey(k));

export function keyIdOf(publicKey) {
  const der = asPublic(publicKey).export({ type: 'spki', format: 'der' });
  return `ed25519:${createHash('sha256').update(der).digest('hex').slice(0, 16)}`;
}

// Writes <base>.key (private, mode 600) and <base>.pub. Never overwrites.
export function generateSigningKey(base) {
  for (const f of [`${base}.key`, `${base}.pub`]) if (existsSync(f)) throw new Error(`${f} already exists; not overwriting a key`);
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const priv = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pub = publicKey.export({ type: 'spki', format: 'pem' });
  writeFileSync(`${base}.key`, priv, { mode: 0o600, flag: 'wx' });
  writeFileSync(`${base}.pub`, pub, { flag: 'wx' });
  return { keyId: keyIdOf(publicKey), privateFile: `${base}.key`, publicFile: `${base}.pub` };
}

export function loadPrivateKey(file) {
  let text;
  try { text = readFileSync(file, 'utf8'); } catch (e) { throw new Error(`could not read signing key ${file}: ${e.code === 'ENOENT' ? 'no such file (create one with mcpready keygen)' : e.message}`); }
  let key;
  try { key = createPrivateKey(text); } catch { throw new Error(`${file} is not a PEM private key`); }
  if (key.asymmetricKeyType !== 'ed25519') throw new Error(`${file} is a ${key.asymmetricKeyType} key; mcpready signs with Ed25519 (mcpready keygen)`);
  return key;
}

export function loadPublicKey(file) {
  let text;
  try { text = readFileSync(file, 'utf8'); } catch (e) { throw new Error(`could not read public key ${file}: ${e.code === 'ENOENT' ? 'no such file' : e.message}`); }
  try {
    const key = createPublicKey(text);
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('not ed25519');
    return key;
  } catch { throw new Error(`${file} is not an Ed25519 public key (PEM)`); }
}

// What a document is, and the fingerprint that covers its content.
export function subjectOf(doc) {
  if (doc?.kind === 'mcpready-assessment') return { kind: 'assessment', sha256: doc.meta?.sha256, id: doc.meta?.assessmentId };
  if (doc?.kind === 'mcpready-fleet') return { kind: 'fleet', sha256: doc.meta?.sha256, id: doc.meta?.fleetId };
  return { kind: 'report', sha256: doc?.meta?.contentSha256, id: doc?.meta?.reportId };
}

function statement(s) {
  return Buffer.from(`${SIG_VERSION}\n${stableStringify({ kind: s.kind, sha256: s.sha256, id: s.id, signedAt: s.signedAt, signer: s.signer ?? null, keyId: s.keyId })}`);
}

// Adds doc.signature. Call after the document has been fingerprinted.
export function signDocument(doc, privateKey, { signer = null, now = new Date() } = {}) {
  const subject = subjectOf(doc);
  if (!subject.sha256) throw new Error('the document has no fingerprint to sign');
  const publicKey = createPublicKey(privateKey);
  const s = { ...subject, signedAt: now.toISOString(), signer: signer || null, keyId: keyIdOf(publicKey) };
  doc.signature = {
    alg: 'Ed25519', version: SIG_VERSION, kind: s.kind, id: s.id, sha256: s.sha256, signedAt: s.signedAt, signer: s.signer, keyId: s.keyId,
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }),
    value: sign(null, statement(s), privateKey).toString('base64'),
  };
  return doc;
}

// fingerprintOk: result of the document's own fingerprint check.
// trusted: a public key the reader already trusts (verify --public-key).
// Returns { signed, ok, trusted, keyId, signer, signedAt, reason }
export function verifySignature(doc, { trusted = null } = {}) {
  const sig = doc?.signature;
  if (!sig) return { signed: false, ok: !trusted, trusted: false, reason: trusted ? 'the document is not signed' : null };
  const subject = subjectOf(doc);
  const base = { signed: true, keyId: sig.keyId, signer: sig.signer, signedAt: sig.signedAt };
  if (sig.alg !== 'Ed25519' || sig.version !== SIG_VERSION) return { ...base, ok: false, trusted: false, reason: `unsupported signature (${sig.alg} ${sig.version})` };
  if (sig.kind !== subject.kind || sig.sha256 !== subject.sha256 || sig.id !== subject.id) return { ...base, ok: false, trusted: false, reason: 'the signature is for different content' };
  let key;
  try { key = trusted ? asPublic(trusted) : createPublicKey(sig.publicKey); } catch { return { ...base, ok: false, trusted: false, reason: 'the embedded public key is unreadable' }; }
  const keyId = keyIdOf(key);
  if (keyId !== sig.keyId) return { ...base, ok: false, trusted: false, reason: trusted ? `signed with ${sig.keyId}, not with the trusted key ${keyId}` : 'the key ID does not match the embedded key' };
  let good = false;
  try { good = verify(null, statement({ ...subject, signedAt: sig.signedAt, signer: sig.signer, keyId: sig.keyId }), key, Buffer.from(String(sig.value), 'base64')); } catch { good = false; }
  if (!good) return { ...base, ok: false, trusted: false, reason: 'the signature is not valid' };
  return { ...base, ok: true, trusted: Boolean(trusted), reason: null };
}

// One line for terminals and HTML footers.
export function describeSignature(sig) {
  if (!sig) return null;
  return `Signed${sig.signer ? ` by ${sig.signer}` : ''} with key ${sig.keyId} on ${String(sig.signedAt).slice(0, 10)}`;
}
