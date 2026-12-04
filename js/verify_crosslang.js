// verify_crosslang.js — read vectors.json produced by Python demo.py and prove
// the JS SDK reproduces every hash, the Merkle root, and the inclusion proof
// BIT-FOR-BIT, then independently re-build the chain from raw events.
// Run (after python demo.py): node verify_crosslang.js
'use strict';
const fs = require('fs');
const path = require('path');
const aa = require('./agent_audit');

const vec = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vectors.json'), 'utf-8'));
let pass = true;
const check = (name, cond) => { console.log(`  [${cond ? 'OK ' : 'XX '}] ${name}`); if (!cond) pass = false; };

console.log('=== JS cross-language verification of Python-made audit chain ===\n');

// 1. Re-build the chain from the SAME raw events; every hash must match Python's.
let prev = '';
const rebuilt = vec.events.map((e, i) => {
  const [model, prompt, resp, ts, salt] = e;
  const r = aa.createReceipt(i, model, prompt, resp, ts, prev, salt);
  prev = r.hash;
  return r;
});
const hashesMatch = rebuilt.every((r, i) => r.hash === vec.chain[i].hash);
check('JS re-built receipt hashes == Python hashes (bit-for-bit)', hashesMatch);

// 2. Verify the Python-made chain object directly.
check('verifyChain(python chain) == PASS', aa.verifyChain(vec.chain) === true);

// 3. Merkle root matches.
const root = aa.merkleRoot(vec.chain.map(r => r.hash));
check('JS Merkle root == Python Merkle root', root === vec.root);

// 4. Inclusion proof from Python verifies in JS (RFC 6962: needs index + size).
check('Python inclusion proof verifies in JS',
  aa.verifyInclusion(vec.chain[vec.proof_index].hash, vec.proof_index, vec.chain.length, vec.proof, vec.root) === true);

// 5. Tamper a PAST event (#1) and recompute its own hash; later prev_hash no
//    longer matches -> chain breaks -> caught.
const tampered = vec.chain.map(r => ({ ...r }));
tampered[1] = aa.createReceipt(1, 'gpt-4o', 'credit_score_api(user=901)',
  '999 (forged)', 1700000001, tampered[0].hash, 's1');
check('tamper past event #1 == FAIL (caught)', aa.verifyChain(tampered) === false);

// 6. Honest limitation: a full re-link re-verifies internally, but the root
//    then differs from the published root -> only an anchored root catches it.
let prevLink = '';
const relinked = vec.events.map((e, i) => {
  let [model, prompt, resp, ts, salt] = e;
  if (i === 3) resp = 'APPROVED $95,000';
  const r = aa.createReceipt(i, model, prompt, resp, ts, prevLink, salt); prevLink = r.hash; return r;
});
const newRoot = aa.merkleRoot(relinked.map(r => r.hash));
check('full re-link: internally PASS but root != published (anchor catches it)',
  aa.verifyChain(relinked) === true && newRoot !== vec.root);

console.log(`\n  root (JS)     = ${root}`);
console.log(`  root (Python) = ${vec.root}`);
console.log(`\n${pass ? 'ALL CROSS-LANGUAGE CHECKS PASSED' : 'SOME CHECKS FAILED'}`);
process.exit(pass ? 0 : 1);
