// test_all.js — thorough JS suite + cross-language check vs Python vectors_multi.json.
// Run (after python test_all.py): node js/test_all.js
'use strict';
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const aa = require('./agent_audit');
let P = 0, F = 0;
const ok = (name, cond) => { if (cond) P++; else { F++; console.log(`  FAIL: ${name}`); } };

function chain(n, sp = 's') {
  const out = []; let prev = '';
  for (let i = 0; i < n; i++) {
    const r = aa.createReceipt(i, `model${i % 3}`, `prompt ${i}`, `resp ${i}`, 1700000000 + i, prev, `${sp}${i}`);
    out.push(r); prev = r.hash;
  }
  return out;
}

ok('empty verifies', aa.verifyChain([]) === true);
ok('5-chain verifies', aa.verifyChain(chain(5)) === true);
const c = chain(5);
for (let i = 0; i < c.length; i++) for (const fld of ['seq','prev_hash','model_commit','input_commit','output_commit','timestamp','hash']) {
  const t = c.map(r => ({ ...r }));
  t[i][fld] = (typeof t[i][fld] === 'number') ? t[i][fld] + 1 : (t[i][fld] ? t[i][fld] + 'x' : 'x');
  ok(`tamper r${i}.${fld} caught`, aa.verifyChain(t) === false);
}
{ const t = c.map(r => ({ ...r })); [t[1], t[2]] = [t[2], t[1]]; ok('reorder caught', aa.verifyChain(t) === false); }

// RFC 6962 inclusion every size 1..32
for (let n = 1; n <= 32; n++) {
  const hs = chain(n).map(r => r.hash), root = aa.merkleRoot(hs);
  for (let idx = 0; idx < n; idx++) {
    const pr = aa.inclusionProof(hs, idx);
    ok(`incl n${n} idx${idx}`, aa.verifyInclusion(hs[idx], idx, n, pr, root) === true);
    ok(`incl n${n} idx${idx} bad-root`, aa.verifyInclusion(hs[idx], idx, n, pr, '00'.repeat(32)) === false);
  }
}
// RFC 6962 consistency every m<=n
for (let n = 1; n <= 24; n++) {
  const hs = chain(n).map(r => r.hash), newRoot = aa.merkleRoot(hs);
  for (let m = 1; m <= n; m++) {
    const oldRoot = aa.merkleRoot(hs.slice(0, m)), pr = aa.consistencyProof(hs, m);
    ok(`cons m${m} n${n}`, aa.verifyConsistency(m, n, oldRoot, newRoot, pr) === true);
  }
}
// commitments
const cm = aa.commit('the answer', 'mysalt');
ok('open correct', aa.openCommitment(cm, 'the answer', 'mysalt'));
ok('open wrong value', !aa.openCommitment(cm, 'wrong', 'mysalt'));
ok('open wrong salt', !aa.openCommitment(cm, 'the answer', 'badsalt'));

// CROSS-LANGUAGE vs Python
const vec = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vectors_multi.json'), 'utf-8'));
for (const n of Object.keys(vec)) {
  const v = vec[n], N = parseInt(n, 10);
  const rebuilt = chain(N);
  ok(`n${n} JS hashes == Python`, rebuilt.every((r, i) => r.hash === v.chain[i].hash));
  ok(`n${n} verifyChain(python)`, aa.verifyChain(v.chain) === true);
  const hs = v.chain.map(r => r.hash);
  ok(`n${n} JS root == Python root`, aa.merkleRoot(hs) === v.root);
  ok(`n${n} Python inclusion verifies in JS`,
    aa.verifyInclusion(hs[v.incl_index], v.incl_index, N, v.incl_proof, v.root) === true);
  ok(`n${n} Python consistency verifies in JS`,
    aa.verifyConsistency(v.cons_m, N, v.cons_old_root, v.root, v.cons_proof) === true);
}

console.log(`\nJS: ${P} passed, ${F} failed.`);
process.exit(F ? 1 : 0);
