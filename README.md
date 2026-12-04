# agent-audit

**Tamper-evident "black-box flight recorder" for AI agents.** A cryptographic,
append-only log of what an AI agent did — so any later alteration is detectable,
you can prove a *single* decision to an auditor without revealing the rest, and
you can prove the log was *only appended to, never rewritten*.

Python + JavaScript SDKs that are **byte-for-byte compatible** (and a C verifier
to prove it): a receipt / root / signature made in Python verifies in JS and C.

Built on the **RFC 6962 transparency-log** construction — the exact design behind
Google Certificate Transparency — plus a SHA-256 hash chain, HMAC, and **Ed25519**
asymmetric signatures. **No ZK, no magic: standard, auditable cryptography.**

## Install
```sh
pip install agent-audit      # Python 3.8+, zero dependencies
npm install agent-audit      # Node 14+,  zero dependencies (uses built-in crypto)
```

## Why
Logs in Datadog / LangSmith / CloudWatch are **mutable** — a company or an
attacker can edit them after the fact. For regulated AI (EU AI Act, fintech,
health, HR), you must *prove* what the model did and that the record is intact.

## Features (all implemented + tested, not stubs)
| Feature | What it does | Root idea |
|---|---|---|
| **Hash chain** | each receipt links `prev_hash` → altering any past event breaks the chain | Git/blockchain |
| **Causal binding** | each receipt locks `model + prompt + output + prev` — can't later claim a different model/prompt made a decision | Nyaya |
| **Canonical serialization** | fixed US-separated byte framing → Python/JS/C hash identically | Panini |
| **Inclusion proof** | prove ONE event is in the log (~log₂N hashes) without revealing the rest | RFC 6962 / Pingala-Meru |
| **Consistency proof** | prove the log was **only appended to, never rewritten** — defeats the full-re-link attack | RFC 6962 |
| **HMAC head signing** | only the key holder can seal the log head (symmetric) | HMAC-SHA256 |
| **Ed25519 signing** | a third-party auditor verifies the head with only the **public key** — no secret shared | RFC 8032 |
| **Anchoring** | pin the head externally; `check_against_anchor` catches any later rewrite | — |
| **Durable store** | `FileAuditLog` appends each receipt to disk (JSONL) — survives crash/restart | — |
| **Selective disclosure** | payloads hidden as salted commitments; reveal `(value, salt)` to open one | — |

The pure-Python Ed25519 is **byte-identical to Node's native `crypto`** (both RFC 8032),
so a signature made in Python verifies in JS and vice-versa. See `examples/` for an
OpenAI wrapper and a LangChain callback handler (both runnable with no API key).

## Use
```python
import agent_audit as aa

# durable, crash-safe log on disk
log = aa.FileAuditLog("audit.jsonl")
log.append("gpt-4o", "Approve loan #901?", "reviewing")
log.append("gpt-4o", "credit_score(901)", "745")
log.verify()                      # True
log.anchor("anchor.json")         # pin head to git/S3-Object-Lock/a tx
log.check_against_anchor("anchor.json")   # True only if the log was ONLY appended to

# prove ONE event to an auditor, rest hidden
inc = log.prove_inclusion(1)
aa.verify_inclusion(inc["receipt_hash"], inc["index"], inc["tree_size"], inc["proof"], inc["root"])
log.open(1, "response", "745")    # selective disclosure

# Ed25519: operator signs the head; an auditor verifies with the PUBLIC key only
seed = aa.gen_ed25519_seed()
pub  = aa.ed25519_public_key(seed)        # publish this
sig  = aa.ed25519_sign(log.head(), seed)
aa.ed25519_verify(log.head(), sig, pub)   # auditor runs this — no secret needed
```
```js
const aa = require('agent-audit');   // same API, same hashes AND same signatures
```

## Verify it yourself
```sh
python3 python/test_all.py       # 2782: chain + RFC6962 inclusion/consistency vs brute force
python3 python/test_features.py  # 20:   HMAC, AuditLog, anchoring, disclosure, robustness
python3 python/test_crypto.py    # 19:   Ed25519 + durable FileAuditLog
node    js/test_all.js           # 1427: + cross-language parity vs Python vectors
node    js/test_features.js       # 18:   + Python-signed head verifies in JS
node    js/test_crypto.js         # 14:   + JS Ed25519 signature == Python signature (bit-for-bit)
python3 python/demo.py && node js/verify_crosslang.js   # end-to-end + bit-for-bit
cc -O2 -std=c11 c/agent_audit.c -o aa && ./aa            # C reproduces the same root
python3 examples/openai_wrapper.py        # runnable OpenAI-style audited calls
python3 examples/langchain_callback.py    # runnable LangChain callback + durability
```
All produce the **same root** and the **same Ed25519 signatures** across Python/JS/C.

## Honest notes (read these)
- A hash chain alone catches tampering of any *past* event. A determined attacker
  who controls the whole store can **re-link every receipt** so the chain
  re-verifies — but then the **head/root changes**. The **consistency proof** +
  an **anchored root** is what catches that; `check_against_anchor` demonstrates it.
  You still have to anchor the root somewhere append-only (git, S3 Object-Lock, a
  tx, a timestamped email). The SDK makes and checks it; you choose the anchor.
- This is **not** zero-knowledge. Commitments hide payloads until opened; the
  inclusion proof hides *other* events, not the proven one.
- Deterministic cross-language hashes need explicit `timestamp`/`salt` (don't use
  wall-clock if you want reproducibility). `AuditLog` keeps salts privately so
  commitments stay hiding.
- All `verify_*` return `False` on malformed input (they never throw).

## License — dual (free for open source, paid for proprietary)

This project is **dual-licensed**:

- **Free** under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — use,
  modify and redistribute freely, as long as you keep it open-source and share
  your source (including when it runs over a network / as a hosted service).
- **Commercial license** — if you want to embed this in a **closed-source or
  proprietary product**, run it as a hosted/SaaS compliance service, or ship it
  to clients without releasing your source, a paid commercial license is
  available (adds support + maintained SOC2 / EU-AI-Act export + signed builds).

Contact for a commercial license: **https://github.com/Amanbhaw** ·
**https://fiverr.com/amanbhawsar198**

See `LICENSE` and `LICENSE-AGPL-3.0.txt` for full terms.
