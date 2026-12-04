"""demo.py — build an agent audit chain, run the tamper demo, and write test
vectors for the JS cross-language verifier. Run: python3 demo.py"""
import json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
import agent_audit as aa

# A fintech loan-approval agent's actions (fixed timestamps+salts so Python==JS).
EVENTS = [
    ("gpt-4o",          "Approve loan #901?",            "reviewing",        1700000000, "s0"),
    ("gpt-4o",          "credit_score_api(user=901)",    "745",              1700000001, "s1"),
    ("claude-opus-4-8", "risk_check(amount=15000)",      "low risk",         1700000002, "s2"),
    ("claude-opus-4-8", "final decision",                "APPROVED $15,000", 1700000003, "s3"),
]

def build():
    chain, prev = [], ""
    for i, (model, prompt, resp, ts, salt) in enumerate(EVENTS):
        rec = aa.create_receipt(i, model, prompt, resp, ts, prev_hash=prev, salt=salt)
        chain.append(rec); prev = rec["hash"]
    return chain

def main():
    chain = build()
    print("=== agent-audit: AI AGENT BLACK-BOX FLIGHT RECORDER ===\n")
    for r in chain:
        print(f"  seq {r['seq']}  hash {r['hash'][:16]}...  prev {(r['prev_hash'] or 'GENESIS')[:16]}")
    root = aa.merkle_root([r["hash"] for r in chain])
    print(f"\n  Merkle root (Meru): {root}")

    print(f"\n1. Original chain verify     : {'PASS (unaltered)' if aa.verify_chain(chain) else 'FAIL'}")

    # Selective disclosure: prove event #3's output to an auditor WITHOUT the rest.
    hs = [r["hash"] for r in chain]
    proof = aa.inclusion_proof(hs, 3)
    ok = aa.verify_inclusion(chain[3]["hash"], 3, len(chain), proof, root)
    print(f"2. Inclusion proof event #3  : {'PASS' if ok else 'FAIL'}  "
          f"({len(proof)} sibling hashes = {len(proof)*32} bytes, rest of log hidden)")
    # Consistency: prove the first 2 events were only APPENDED to (not rewritten).
    old_root = aa.merkle_root(hs[:2])
    cproof = aa.consistency_proof(hs, 2)
    cok = aa.verify_consistency(2, 4, old_root, root, cproof)
    print(f"   Consistency (2->4 append)  : {'PASS (append-only proven)' if cok else 'FAIL'}")
    opened = aa.open_commitment(chain[3]["output_commit"], "APPROVED $15,000", "s3")
    print(f"3. Open commitment (#3 output): {'PASS (APPROVED $15,000)' if opened else 'FAIL'}")

    # Tamper CASE A (realistic: an insider edits ONE stored record, e.g. the
    # credit score at event #1, and recomputes that receipt's own hash).
    # Every later receipt's prev_hash still points at the ORIGINAL #1 hash,
    # so the chain breaks -> caught.
    tampered = [dict(r) for r in chain]
    tampered[1] = aa.create_receipt(1, "gpt-4o", "credit_score_api(user=901)",
                                    "999 (forged)", 1700000001,
                                    prev_hash=tampered[0]["hash"], salt="s1")
    print(f"\n4. Tamper event #1 (score->999): "
          f"{'TAMPER CAUGHT' if not aa.verify_chain(tampered) else 'MISSED (BUG)'}"
          "  (later prev_hash != forged hash)")

    # Tamper CASE B (honest limitation): if the attacker controls the WHOLE store
    # and re-links every later receipt, the chain re-verifies internally -- the
    # only thing that still changes is the HEAD hash / Merkle root. That is why
    # you ANCHOR the published root (git commit, S3 object-lock, a tx, email).
    relinked, prev = [], ""
    forged_events = list(EVENTS); forged_events[3] = ("claude-opus-4-8", "final decision",
                                                      "APPROVED $95,000", 1700000003, "s3")
    for i, (model, prompt, resp, ts, salt) in enumerate(forged_events):
        rec = aa.create_receipt(i, model, prompt, resp, ts, prev_hash=prev, salt=salt)
        relinked.append(rec); prev = rec["hash"]
    new_root = aa.merkle_root([r["hash"] for r in relinked])
    print(f"5. Full re-link ($15k->$95k)  : chain re-verifies internally "
          f"({'PASS' if aa.verify_chain(relinked) else 'FAIL'}), "
          f"BUT root != published root -> {'CAUGHT BY ANCHOR' if new_root != root else 'MISSED'}")

    # Write vectors for the JS verifier (bit-for-bit cross-language check).
    out = os.path.join(os.path.dirname(__file__), "..", "vectors.json")
    with open(out, "w") as f:
        json.dump({"events": EVENTS, "chain": chain, "root": root,
                   "proof_index": 3, "proof": proof}, f, indent=2)
    print(f"\n   wrote test vectors -> {os.path.abspath(out)}")

if __name__ == "__main__":
    main()
