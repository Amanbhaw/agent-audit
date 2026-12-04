"""test_crypto.py — Ed25519 asymmetric signing + durable FileAuditLog.
Writes a cross-language Ed25519 vector for js/test_crypto.js.
Run: python3 python/test_crypto.py"""
import os, sys, json, tempfile
sys.path.insert(0, os.path.dirname(__file__))
import agent_audit as aa

P = F = 0
def ok(name, cond):
    global P, F
    if cond: P += 1
    else: F += 1; print(f"  FAIL: {name}")

# ---- Ed25519 ----
seed = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
pub = aa.ed25519_public_key(seed)
# RFC 8032 determinism: known-good values also produced by Node's native crypto
ok("pubkey deterministic/known",
   pub == "3ccd241cffc9b3618044b97d036d8614593d8b017c340f1dee8773385517654b")
msg = "root:deadbeef"
sig = aa.ed25519_sign(msg, seed)
ok("sign deterministic", sig == aa.ed25519_sign(msg, seed))
ok("verify correct", aa.ed25519_verify(msg, sig, pub))
ok("verify wrong msg", not aa.ed25519_verify("other", sig, pub))
ok("verify wrong sig", not aa.ed25519_verify(msg, "00" * 64, pub))
ok("verify wrong pubkey", not aa.ed25519_verify(msg, sig, "11" * 32))
ok("verify bad input no crash", aa.ed25519_verify(msg, "zz", "qq") is False)
ok("seed gen is 64 hex chars", len(aa.gen_ed25519_seed()) == 64)
# two different seeds -> different keys/sigs
s2 = "ff" * 32
ok("different seed different pubkey", aa.ed25519_public_key(s2) != pub)

# ---- FileAuditLog durability ----
tmp = tempfile.mkdtemp()
path = os.path.join(tmp, "audit.jsonl")
log = aa.FileAuditLog(path)
for i in range(5):
    log.append(f"model{i}", f"prompt {i}", f"resp {i}", timestamp=1700000000 + i, salt=f"s{i}")
ok("file log verifies", log.verify())
head1 = log.head()

# reopen from disk — must reload, verify, same head, and salts preserved for open()
re = aa.FileAuditLog(path)
ok("reopened size == 5", re.size == 5)
ok("reopened verifies", re.verify())
ok("reopened same head", re.head() == head1)
ok("reopened open() works (salt persisted)", re.open(2, "response", "resp 2"))
ok("reopened open() rejects wrong", not re.open(2, "response", "WRONG"))

# append after reopen continues the same chain
re.append("model5", "prompt 5", "resp 5", timestamp=1700000005, salt="s5")
ok("append after reopen verifies", re.verify())
ok("append after reopen grew", re.size == 6)
re2 = aa.FileAuditLog(path)
ok("second reopen sees 6", re2.size == 6 and re2.verify())

# anchor + consistency on the durable log
anchor = os.path.join(tmp, "anchor.json")
re2.anchor(anchor)
re2.append("model6", "p6", "r6", timestamp=1700000006, salt="s6")
ok("durable append-only passes anchor", re2.check_against_anchor(anchor))

# ---- cross-language Ed25519 vector for JS ----
with open(os.path.join(os.path.dirname(__file__), "..", "ed25519_vector.json"), "w") as f:
    json.dump({"seed": seed, "pubkey": pub, "message": msg, "signature": sig}, f)

print(f"\nPython crypto: {P} passed, {F} failed.")
sys.exit(1 if F else 0)
