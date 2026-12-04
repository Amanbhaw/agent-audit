// test_features.js — HMAC, AuditLog, anchoring, selective disclosure, robustness,
// + cross-language HMAC check (Python-signed head verifies in JS).
// Run (after python test_features.py): node js/test_features.js
'use strict';
const fs = require('fs'), os = require('os'), path = require('path');
const aa = require('./agent_audit');
let P = 0, F = 0;
const ok = (name, cond) => { if (cond) P++; else { F++; console.log(`  FAIL: ${name}`); } };

// HMAC
const root = 'ab'.repeat(32);
const sig = aa.signHead(root, 'secret');
ok('verifyHead correct', aa.verifyHead(root, sig, 'secret'));
ok('verifyHead wrong key', !aa.verifyHead(root, sig, 'other'));
ok('verifyHead wrong sig', !aa.verifyHead(root, '00'.repeat(32), 'secret'));
ok('verifyHead bad input no crash', aa.verifyHead(null, null, null) === false);

// AuditLog
const log = new aa.AuditLog('k');
for (let i = 0; i < 6; i++) log.append(`model${i}`, `prompt ${i}`, `resp ${i}`, 1700000000 + i, `s${i}`);
ok('size == 6', log.size === 6);
ok('log verifies', log.verify());
ok('open correct', log.open(3, 'response', 'resp 3'));
ok('open wrong', !log.open(3, 'response', 'WRONG'));

const inc = log.proveInclusion(4);
ok('log inclusion verifies', aa.verifyInclusion(inc.receipt_hash, inc.index, inc.tree_size, inc.proof, inc.root));
const con = log.proveConsistency(3);
ok('log consistency verifies', aa.verifyConsistency(con.old_size, con.new_size, con.old_root, con.new_root, con.proof));
const sh = log.signedHead();
ok('signed head verifies', aa.verifyHead(sh.root, sh.signature, 'k'));

// anchoring
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'aa-'));
const anchorPath = path.join(tmp, 'anchor.json');
log.anchor(anchorPath);
log.append('model6', 'p6', 'r6', 1700000006, 's6');
ok('append-only passes anchor', log.checkAgainstAnchor(anchorPath));

const evil = new aa.AuditLog('k');
const payloads = [['model0','prompt 0','HACKED'],['model1','prompt 1','resp 1'],['model2','prompt 2','resp 2'],
  ['model3','prompt 3','resp 3'],['model4','prompt 4','resp 4'],['model5','prompt 5','resp 5'],['model6','p6','r6']];
payloads.forEach((p, i) => evil.append(p[0], p[1], p[2], 1700000000 + i, `s${i}`));
ok('evil chain self-verifies', evil.verify());
ok('anchor CATCHES re-link', !evil.checkAgainstAnchor(anchorPath));

// JSON round-trip
const log2 = aa.AuditLog.fromJSON(log.toJSON());
ok('fromJSON verifies', log2.verify());
ok('fromJSON same head', log2.head() === log.head());

// input validation
try { new aa.AuditLog().append(123, 'p', 'r'); ok('append non-str throws', false); }
catch (e) { ok('append non-str throws', e instanceof TypeError); }

// CROSS-LANGUAGE: Python-signed head verifies in JS
const hv = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'hmac_vector.json'), 'utf-8'));
ok('Python HMAC head verifies in JS', aa.verifyHead(hv.root, hv.signature, hv.key));

console.log(`\nJS features: ${P} passed, ${F} failed.`);
process.exit(F ? 1 : 0);
