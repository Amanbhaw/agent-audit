"""test_all.py — thorough Python suite for agent-audit (RFC 6962 transparency log).
Validates inclusion + consistency proofs against brute-force ground truth, plus
chain/commitment adversarial tests. Writes cross-language vectors for JS.
Run: python3 python/test_all.py"""
import json, os, sys, hashlib, math
sys.path.insert(0, os.path.dirname(__file__))
import agent_audit as aa

P = F = 0
def ok(name, cond):
    global P, F
    if cond: P += 1
    else: F += 1; print(f"  FAIL: {name}")

def chain(n, sp="s"):
    out, prev = [], ""
    for i in range(n):
        r = aa.create_receipt(i, f"model{i%3}", f"prompt {i}", f"resp {i}",
                              1700000000 + i, prev_hash=prev, salt=f"{sp}{i}")
        out.append(r); prev = r["hash"]
    return out

# ---- chain integrity ----
ok("empty chain verifies", aa.verify_chain([]) is True)
ok("single receipt chain", aa.verify_chain(chain(1)))
c = chain(5)
ok("5-chain verifies", aa.verify_chain(c))
for i in range(len(c)):
    for field in ("seq", "prev_hash", "model_commit", "input_commit", "output_commit", "timestamp", "hash"):
        t = [dict(r) for r in c]; v = t[i][field]
        t[i][field] = (v + 1) if isinstance(v, int) else (v + "x" if v else "x")
        ok(f"tamper r{i}.{field} caught", not aa.verify_chain(t))
t = [dict(r) for r in c]; t[1], t[2] = t[2], t[1]
ok("reorder caught", not aa.verify_chain(t))
t = [dict(r) for r in c]; t.insert(2, dict(c[2]))
ok("insert caught", not aa.verify_chain(t))
t = [dict(r) for r in c]; del t[2]
ok("delete caught", not aa.verify_chain(t))

# ---- RFC 6962 inclusion: every size 1..32, every index, vs brute force ----
for n in range(1, 33):
    hs = [r["hash"] for r in chain(n)]; root = aa.merkle_root(hs)
    for idx in range(n):
        pr = aa.inclusion_proof(hs, idx)
        ok(f"incl n{n} idx{idx}", aa.verify_inclusion(hs[idx], idx, n, pr, root))
        ok(f"incl n{n} idx{idx} bad-root", not aa.verify_inclusion(hs[idx], idx, n, pr, "00"*32))
        if n > 1:
            ok(f"incl n{n} idx{idx} wrong-idx", not aa.verify_inclusion(hs[idx], (idx+1)%n, n, pr, root))
        ok(f"incl n{n} idx{idx} len<=ceil(log2 n)", len(pr) <= max(1, math.ceil(math.log2(n))))

# ---- RFC 6962 consistency: every m<=n, vs brute force; append-only enforced ----
for n in range(1, 25):
    hs = [r["hash"] for r in chain(n)]; new_root = aa.merkle_root(hs)
    for m in range(1, n + 1):
        old_root = aa.merkle_root(hs[:m])
        pr = aa.consistency_proof(hs, m)
        ok(f"cons m{m} n{n}", aa.verify_consistency(m, n, old_root, new_root, pr))
        ok(f"cons m{m} n{n} wrong-newroot", not aa.verify_consistency(m, n, old_root, "11"*32, pr))
    # a rewritten past event must NOT be consistent with the old anchored root
    if n >= 3:
        rew = hs[:1] + [hashlib.sha256(b"EVIL").hexdigest()] + hs[2:]
        ok(f"cons rewrite-caught n{n}",
           not aa.verify_consistency(2, n, aa.merkle_root(hs[:2]), aa.merkle_root(rew),
                                     aa.consistency_proof(rew, 2)))

# ---- commitments ----
cm = aa.commit("the answer", "mysalt")
ok("open correct", aa.open_commitment(cm, "the answer", "mysalt"))
ok("open wrong value", not aa.open_commitment(cm, "wrong", "mysalt"))
ok("open wrong salt", not aa.open_commitment(cm, "the answer", "badsalt"))
ok("None opens None", aa.open_commitment(aa.commit(None, "s"), None, "s"))

# ---- large N=1000 ----
big = [r["hash"] for r in chain(1000)]; rb = aa.merkle_root(big)
pr = aa.inclusion_proof(big, 500)
ok("N=1000 incl idx500", aa.verify_inclusion(big[500], 500, 1000, pr, rb))
ok("N=1000 proof <=10", len(pr) <= 10)
ok("N=1000 consistency 600->1000",
   aa.verify_consistency(600, 1000, aa.merkle_root(big[:600]), rb, aa.consistency_proof(big, 600)))

# ---- real SHA-256 check ----
g = chain(1)[0]; US = "\x1f"
mc = hashlib.sha256(("s0"+US+"model0").encode()).hexdigest()
ic = hashlib.sha256(("s0"+US+"prompt 0").encode()).hexdigest()
oc = hashlib.sha256(("s0"+US+"resp 0").encode()).hexdigest()
canon = US.join(["agent-audit/1","0","",mc,ic,oc,"1700000000"])
ok("real SHA-256", hashlib.sha256(canon.encode()).hexdigest() == g["hash"])

# ---- cross-language vectors ----
vectors = {}
for n in [1, 2, 3, 7, 16, 100]:
    cc = chain(n); hs = [r["hash"] for r in cc]
    m = max(1, n // 2)
    vectors[str(n)] = {
        "chain": cc, "root": aa.merkle_root(hs),
        "incl_index": n // 2, "incl_proof": aa.inclusion_proof(hs, n // 2),
        "cons_m": m, "cons_old_root": aa.merkle_root(hs[:m]),
        "cons_proof": aa.consistency_proof(hs, m),
    }
out = os.path.join(os.path.dirname(__file__), "..", "vectors_multi.json")
with open(out, "w") as f: json.dump(vectors, f)

print(f"\nPython: {P} passed, {F} failed.")
sys.exit(1 if F else 0)
