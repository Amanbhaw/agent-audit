// agent-audit — tamper-evident "black-box flight recorder" for AI agents (Node.js).
// Byte-for-byte compatible with the Python SDK: a receipt/root made in Python
// verifies here and vice-versa. Zero runtime deps (Node's built-in crypto only).
// Standard hash chain + Merkle tree. No ZK, no magic. MIT licensed.
'use strict';
const crypto = require('crypto');

const VERSION = '0.1.0';
const SPEC = 'agent-audit/1';
const US = '\x1f';

function shaHex(buf) { return crypto.createHash('sha256').update(buf).digest('hex'); }
function shaBuf(buf) { return crypto.createHash('sha256').update(buf).digest(); }

function commit(value, salt) {
  const text = (value === null || value === undefined) ? '' : String(value);
  return shaHex(Buffer.from(salt + US + text, 'utf-8'));
}
function openCommitment(commitHex, value, salt) { return commit(value, salt) === commitHex; }

function canonical(seq, prevHash, modelC, inputC, outputC, timestamp) {
  return [SPEC, String(seq), prevHash || '', modelC, inputC, outputC, String(timestamp)].join(US);
}

function createReceipt(seq, model, prompt, response, timestamp, prevHash = '', salt = '') {
  const modelC = commit(model, salt);
  const inputC = commit(prompt, salt);
  const outputC = commit(response, salt);
  const canon = canonical(seq, prevHash, modelC, inputC, outputC, timestamp);
  return {
    spec: SPEC, seq, prev_hash: prevHash,
    model_commit: modelC, input_commit: inputC, output_commit: outputC,
    timestamp, hash: shaHex(Buffer.from(canon, 'utf-8')),
  };
}

function verifyReceipt(rec) {
  try {
    const canon = canonical(rec.seq, rec.prev_hash, rec.model_commit,
      rec.input_commit, rec.output_commit, rec.timestamp);
    return shaHex(Buffer.from(canon, 'utf-8')) === rec.hash;
  } catch (e) { return false; }
}

function verifyChain(chain) {
  try {
    let prev = '';
    for (const rec of chain) {
      if (rec.prev_hash !== prev) return false;
      if (!verifyReceipt(rec)) return false;
      prev = rec.hash;
    }
    return true;
  } catch (e) { return false; }
}

// ---- RFC 6962 transparency-log Merkle tree (same as Certificate Transparency) ----
// Supports INCLUSION proofs (one event is in the log) and CONSISTENCY proofs
// (the log was only APPENDED to, never rewritten -> defeats full-re-link attack).
function H0(entry) { return shaBuf(Buffer.concat([Buffer.from([0x00]), entry])); }
function H1(a, b) { return shaBuf(Buffer.concat([Buffer.from([0x01]), a, b])); }
function lpo2(n) { let k = 1; while (k * 2 < n) k *= 2; return k; }
function entries(hs) { return hs.map(h => Buffer.from(h, 'hex')); }

function mth(items) {
  const n = items.length;
  if (n === 0) return shaBuf(Buffer.alloc(0));
  if (n === 1) return H0(items[0]);
  const k = lpo2(n);
  return H1(mth(items.slice(0, k)), mth(items.slice(k)));
}

function merkleRoot(receiptHashes) { return mth(entries(receiptHashes)).toString('hex'); }

function path(m, items) {
  const n = items.length;
  if (n === 1) return [];
  const k = lpo2(n);
  if (m < k) return path(m, items.slice(0, k)).concat([mth(items.slice(k))]);
  return path(m - k, items.slice(k)).concat([mth(items.slice(0, k))]);
}

function inclusionProof(receiptHashes, index) {
  return path(index, entries(receiptHashes)).map(p => p.toString('hex'));
}

function verifyInclusion(receiptHash, index, treeSize, proof, root) {
 try {
  if (index < 0 || index >= treeSize) return false;
  let fn = index, sn = treeSize - 1;
  let r = H0(Buffer.from(receiptHash, 'hex'));
  for (const pHex of proof) {
    if (sn === 0) return false;
    const p = Buffer.from(pHex, 'hex');
    if ((fn & 1) || (fn === sn)) {
      r = H1(p, r);
      if (!(fn & 1)) { while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; } }
    } else { r = H1(r, p); }
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && r.toString('hex') === root;
 } catch (e) { return false; }
}

function subproof(m, items, b) {
  const n = items.length;
  if (m === n) return b ? [] : [mth(items)];
  const k = lpo2(n);
  if (m <= k) return subproof(m, items.slice(0, k), b).concat([mth(items.slice(k))]);
  return subproof(m - k, items.slice(k), false).concat([mth(items.slice(0, k))]);
}

function consistencyProof(receiptHashes, oldSize) {
  const n = receiptHashes.length;
  if (oldSize <= 0 || oldSize >= n) return [];
  return subproof(oldSize, entries(receiptHashes), true).map(p => p.toString('hex'));
}

function verifyConsistency(oldSize, newSize, oldRoot, newRoot, proof) {
 try {
  if (oldSize > newSize) return false;
  if (oldSize === newSize) return proof.length === 0 && oldRoot === newRoot;
  if (oldSize === 0) return proof.length === 0;
  let nodes = proof.map(p => Buffer.from(p, 'hex'));
  if ((oldSize & (oldSize - 1)) === 0) nodes = [Buffer.from(oldRoot, 'hex')].concat(nodes);
  let fn = oldSize - 1, sn = newSize - 1;
  while (fn & 1) { fn >>= 1; sn >>= 1; }
  if (nodes.length === 0) return false;
  let fr = nodes[0], sr = nodes[0];
  for (let i = 1; i < nodes.length; i++) {
    const c = nodes[i];
    if (sn === 0) return false;
    if ((fn & 1) || (fn === sn)) {
      fr = H1(c, fr); sr = H1(c, sr);
      if (!(fn & 1)) { while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; } }
    } else { sr = H1(sr, c); }
    fn >>= 1; sn >>= 1;
  }
  return fn === 0 && fr.toString('hex') === oldRoot && sr.toString('hex') === newRoot;
 } catch (e) { return false; }
}

// ---- HMAC head signing (authenticity on top of integrity) ----
function signHead(root, secretKey) {
  if (typeof root !== 'string' || typeof secretKey !== 'string') throw new TypeError('root and secretKey must be strings');
  return crypto.createHmac('sha256', secretKey).update(root, 'utf-8').digest('hex');
}
function verifyHead(root, signature, secretKey) {
  try {
    const a = Buffer.from(signHead(root, secretKey), 'hex');
    const b = Buffer.from(String(signature), 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch (e) { return false; }
}

// ---- AuditLog: append-only log with proofs, signing, anchoring ----
const fs = require('fs');
class AuditLog {
  constructor(secretKey = null) {
    if (secretKey !== null && typeof secretKey !== 'string') throw new TypeError('secretKey must be string or null');
    this.receipts = []; this.secretKey = secretKey; this._salts = {}; this._payloads = {};
  }
  append(model, prompt, response, timestamp = null, salt = null) {
    if ([model, prompt, response].some(x => typeof x !== 'string')) throw new TypeError('model, prompt, response must be strings');
    const seq = this.receipts.length;
    const ts = timestamp !== null ? Math.trunc(timestamp) : Math.floor(Date.now() / 1000);
    const s = salt !== null ? salt : crypto.randomBytes(8).toString('hex');
    const prev = this.receipts.length ? this.receipts[this.receipts.length - 1].hash : '';
    const rec = createReceipt(seq, model, prompt, response, ts, prev, s);
    this.receipts.push(rec); this._salts[seq] = s;
    this._payloads[seq] = { model, prompt, response };
    return rec;
  }
  get size() { return this.receipts.length; }
  head() { return merkleRoot(this.receipts.map(r => r.hash)); }
  verify() { return verifyChain(this.receipts); }
  open(index, field, value) {
    const map = { model: 'model_commit', prompt: 'input_commit', response: 'output_commit' };
    if (!(field in map)) throw new Error('field must be model|prompt|response');
    if (!(index >= 0 && index < this.receipts.length)) throw new RangeError('index out of range');
    return openCommitment(this.receipts[index][map[field]], value, this._salts[index]);
  }
  proveInclusion(index) {
    if (!(index >= 0 && index < this.receipts.length)) throw new RangeError('index out of range');
    const hs = this.receipts.map(r => r.hash);
    return { receipt_hash: hs[index], index, tree_size: hs.length, proof: inclusionProof(hs, index), root: merkleRoot(hs) };
  }
  proveConsistency(oldSize) {
    if (!(oldSize > 0 && oldSize <= this.receipts.length)) throw new Error('old_size must be in 1..size');
    const hs = this.receipts.map(r => r.hash);
    return { old_size: oldSize, new_size: hs.length, old_root: merkleRoot(hs.slice(0, oldSize)), new_root: merkleRoot(hs), proof: consistencyProof(hs, oldSize) };
  }
  signedHead() {
    if (!this.secretKey) throw new Error('AuditLog has no secretKey; cannot sign');
    const r = this.head();
    return { root: r, size: String(this.size), signature: signHead(r, this.secretKey) };
  }
  anchor(path) {
    const rec = { root: this.head(), size: this.size, anchored_at: Math.floor(Date.now() / 1000) };
    if (this.secretKey) rec.signature = signHead(rec.root, this.secretKey);
    fs.writeFileSync(path, JSON.stringify(rec));
    return rec;
  }
  checkAgainstAnchor(path) {
    let a;
    try { a = JSON.parse(fs.readFileSync(path, 'utf-8')); } catch (e) { return false; }
    if (this.secretKey && a.signature && !verifyHead(a.root, a.signature, this.secretKey)) return false;
    const m = parseInt(a.size, 10);
    if (m > this.size) return false;
    const hs = this.receipts.map(r => r.hash);
    return verifyConsistency(m, this.size, a.root, merkleRoot(hs), consistencyProof(hs, m));
  }
  toJSON() { return JSON.stringify({ spec: SPEC, receipts: this.receipts }); }
  static fromJSON(s) { const d = JSON.parse(s); const log = new AuditLog(); log.receipts = d.receipts; return log; }
}

// ---- Ed25519 asymmetric signatures (Node native, RFC 8032) ----
// Byte-identical to the pure-Python SDK. Auditors verify with the PUBLIC key only.
const _ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex'); // seed prefix
const _ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');          // pubkey prefix
function _edPriv(seedHex) {
  const seed = Buffer.from(seedHex, 'hex');
  if (seed.length !== 32) throw new Error('seed must be 32 bytes');
  return crypto.createPrivateKey({ key: Buffer.concat([_ED_PKCS8, seed]), format: 'der', type: 'pkcs8' });
}
function ed25519PublicKey(seedHex) {
  const pub = crypto.createPublicKey(_edPriv(seedHex));
  return pub.export({ format: 'der', type: 'spki' }).slice(-32).toString('hex');
}
function ed25519Sign(message, seedHex) {
  return crypto.sign(null, Buffer.from(message, 'utf-8'), _edPriv(seedHex)).toString('hex');
}
function ed25519Verify(message, signatureHex, publicKeyHex) {
  try {
    const pk = Buffer.from(publicKeyHex, 'hex');
    if (pk.length !== 32) return false;
    const pub = crypto.createPublicKey({ key: Buffer.concat([_ED_SPKI, pk]), format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.from(message, 'utf-8'), pub, Buffer.from(signatureHex, 'hex'));
  } catch (e) { return false; }
}

// ---- FileAuditLog: durable append-only JSONL store (survives crash/restart) ----
class FileAuditLog extends AuditLog {
  constructor(path, secretKey = null) {
    super(secretKey);
    this.path = path;
    this._load();
  }
  _load() {
    try {
      const lines = fs.readFileSync(this.path, 'utf-8').split('\n').filter(Boolean);
      for (const line of lines) {
        const rec = JSON.parse(line);
        this.receipts.push(rec);
        if (rec._salt !== undefined) { this._salts[rec.seq] = rec._salt; delete rec._salt; }
      }
    } catch (e) { /* no file yet */ }
  }
  append(model, prompt, response, timestamp = null, salt = null) {
    const rec = super.append(model, prompt, response, timestamp, salt);
    const line = { ...rec, _salt: this._salts[rec.seq] };  // salt kept locally for later open()
    fs.appendFileSync(this.path, JSON.stringify(line) + '\n');
    return rec;
  }
}

module.exports = {
  VERSION, SPEC, commit, openCommitment, createReceipt, verifyReceipt, verifyChain,
  merkleRoot, inclusionProof, verifyInclusion, consistencyProof, verifyConsistency,
  signHead, verifyHead, ed25519PublicKey, ed25519Sign, ed25519Verify,
  AuditLog, FileAuditLog,
};
