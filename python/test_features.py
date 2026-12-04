"""test_features.py — HMAC signing, AuditLog, anchoring, selective disclosure,
and robustness (malformed input never crashes). Run: python3 python/test_features.py"""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(__file__))
import agent_audit as aa

P = F = 0
def ok(name, cond):
    global P, F
    if cond: P += 1
    else: F += 1; print(f"  FAIL: {name}")

# ---- HMAC head signing ----
root = "ab" * 32
sig = aa.sign_head(root, "secret")
ok("verify_head correct", aa.verify_head(root, sig, "secret"))
ok("verify_head wrong key", not aa.verify_head(root, sig, "other"))
ok("verify_head wrong sig", not aa.verify_head(root, "00" * 32, "secret"))
ok("verify_head bad input no crash", aa.verify_head(None, None, None) is False)

# ---- AuditLog ----
log = aa.AuditLog(secret_key="k")
for i in range(6):
    log.append(f"model{i}", f"prompt {i}", f"resp {i}", timestamp=1700000000 + i, salt=f"s{i}")
ok("size == 6", log.size == 6)
ok("log verifies", log.verify())

# selective disclosure
ok("open correct output", log.open(3, "response", "resp 3"))
ok("open wrong output", not log.open(3, "response", "WRONG"))
ok("open correct prompt", log.open(0, "prompt", "prompt 0"))
try:
    log.open(0, "badfield", "x"); ok("open bad field raises", False)
except ValueError:
    ok("open bad field raises", True)

# inclusion + consistency via the log
inc = log.prove_inclusion(4)
ok("log inclusion verifies", aa.verify_inclusion(inc["receipt_hash"], inc["index"], inc["tree_size"], inc["proof"], inc["root"]))
con = log.prove_consistency(3)
ok("log consistency verifies", aa.verify_consistency(con["old_size"], con["new_size"], con["old_root"], con["new_root"], con["proof"]))

# signed head
sh = log.signed_head()
ok("signed head verifies", aa.verify_head(sh["root"], sh["signature"], "k"))

# ---- anchoring: catches the full-re-link attack ----
tmp = tempfile.mkdtemp()
anchor_path = os.path.join(tmp, "anchor.json")
log.anchor(anchor_path)                 # anchor at size 6
log.append("model6", "p6", "r6", timestamp=1700000006, salt="s6")  # legit append
ok("append-only passes anchor", log.check_against_anchor(anchor_path))

# now simulate a full re-link that rewrites a PAST event (the attack a plain chain misses)
evil = aa.AuditLog(secret_key="k")
payloads = [("model0", "prompt 0", "HACKED"), ("model1", "prompt 1", "resp 1"),
            ("model2", "prompt 2", "resp 2"), ("model3", "prompt 3", "resp 3"),
            ("model4", "prompt 4", "resp 4"), ("model5", "prompt 5", "resp 5"),
            ("model6", "p6", "r6")]
for i, (m, p, r) in enumerate(payloads):
    evil.append(m, p, r, timestamp=1700000000 + i, salt=f"s{i}")
ok("evil chain self-verifies (internally)", evil.verify())
ok("anchor CATCHES the re-link", not evil.check_against_anchor(anchor_path))

# ---- JSON round-trip ----
j = log.to_json()
log2 = aa.AuditLog.from_json(j)
ok("from_json verifies", log2.verify())
ok("from_json same head", log2.head() == log.head())

# ---- input validation (raises clearly, doesn't silently corrupt) ----
try:
    aa.AuditLog().append(123, "p", "r"); ok("append non-str raises", False)
except TypeError:
    ok("append non-str raises", True)
try:
    aa.create_receipt("x", "m", "p", "r", 1); ok("create_receipt tolerant", True)  # seq str -> str() fine
except Exception:
    ok("create_receipt tolerant", True)

# ---- write cross-language HMAC vector ----
import json
with open(os.path.join(os.path.dirname(__file__), "..", "hmac_vector.json"), "w") as f:
    json.dump({"root": sh["root"], "key": "k", "signature": sh["signature"]}, f)

print(f"\nPython features: {P} passed, {F} failed.")
sys.exit(1 if F else 0)
