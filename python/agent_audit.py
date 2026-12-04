"""agent-audit — tamper-evident "black-box flight recorder" for AI agents.

Zero-dependency Python SDK. Builds a cryptographic hash-chain of agent actions
so any later alteration is detectable, plus:
  * Nyaya causal binding  : each receipt locks prev_hash + model hash + input + output
                            (unbroken chain of custody: you cannot later claim a
                            different model/prompt produced a decision).
  * Panini canonical form : deterministic byte framing (US-separated fields) so a
                            receipt made in Python verifies bit-for-bit in JS/C.
  * Pingala / Meru Merkle : O(log N) inclusion proof -> prove ONE event to an auditor
                            (640 bytes for 2^20 events) WITHOUT revealing the rest.
  * Salted commitments    : payloads are hidden; reveal (value, salt) later to open.

This is a standard hash chain + Merkle tree (same primitives Git/blockchains use).
No ZK, no magic — honest crypto. MIT licensed.
"""
from __future__ import annotations
import hashlib
from typing import Any, Dict, List, Optional

__version__ = "0.1.0"
SPEC = "agent-audit/1"
US = "\x1f"  # ASCII unit separator: field delimiter that cannot appear in text


def _sha_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def commit(value: Optional[str], salt: str) -> str:
    """Salted commitment: hides `value` (salt secret) but binds it (SHA-256)."""
    text = "" if value is None else str(value)
    return _sha_hex((salt + US + text).encode("utf-8"))


def open_commitment(commit_hex: str, value: Optional[str], salt: str) -> bool:
    """Selective disclosure: reveal (value, salt) to open a commitment."""
    return commit(value, salt) == commit_hex


def _canonical(seq: int, prev_hash: str, model_commit: str,
               input_commit: str, output_commit: str, timestamp: int) -> str:
    """Panini canonical frame — fixed field order, US-separated, portable to JS/C."""
    return US.join([
        SPEC, str(seq), prev_hash or "", model_commit,
        input_commit, output_commit, str(timestamp),
    ])


def create_receipt(seq: int, model: str, prompt: str, response: str,
                   timestamp: int, prev_hash: str = "", salt: str = "") -> Dict[str, Any]:
    """Create one tamper-evident receipt. Payloads are stored as salted commitments
    (not in cleartext). Returns a dict; `hash` is this receipt's id and the next
    receipt's prev_hash."""
    model_c = commit(model, salt)        # Nyaya: cause = model identity
    input_c = commit(prompt, salt)       # Nyaya: cause = prompt
    output_c = commit(response, salt)    # Nyaya: effect = output
    canon = _canonical(seq, prev_hash, model_c, input_c, output_c, timestamp)
    return {
        "spec": SPEC, "seq": seq, "prev_hash": prev_hash,
        "model_commit": model_c, "input_commit": input_c,
        "output_commit": output_c, "timestamp": timestamp,
        "hash": _sha_hex(canon.encode("utf-8")),
    }


def verify_receipt(rec: Dict[str, Any]) -> bool:
    """Recompute this receipt's hash from its fields; True if untampered.
    Returns False (never raises) on a malformed/incomplete receipt."""
    try:
        canon = _canonical(rec["seq"], rec["prev_hash"], rec["model_commit"],
                           rec["input_commit"], rec["output_commit"], rec["timestamp"])
        return _sha_hex(canon.encode("utf-8")) == rec["hash"]
    except Exception:
        return False


def verify_chain(chain: List[Dict[str, Any]]) -> bool:
    """True iff every receipt is self-consistent AND prev_hash links are unbroken.
    Any altered past field, reorder, insert, or delete breaks this.
    Returns False (never raises) on malformed input."""
    try:
        prev = ""
        for rec in chain:
            if rec["prev_hash"] != prev:
                return False
            if not verify_receipt(rec):
                return False
            prev = rec["hash"]
        return True
    except Exception:
        return False


# ---------------- RFC 6962 transparency-log Merkle tree ----------------
# Same construction as Google Certificate Transparency. Supports both
# INCLUSION proofs (prove one event is in the log) and CONSISTENCY proofs
# (prove the log was only APPENDED to, never rewritten -> defeats the
# full-re-link attack that a plain hash chain cannot catch on its own).
def _H0(entry: bytes) -> bytes:      # leaf hash
    return hashlib.sha256(b"\x00" + entry).digest()


def _H1(a: bytes, b: bytes) -> bytes:  # internal node hash
    return hashlib.sha256(b"\x01" + a + b).digest()


def _lpo2(n: int) -> int:
    """Largest power of 2 strictly less than n (n >= 2)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _mth(items: List[bytes]) -> bytes:
    """RFC 6962 Merkle Tree Hash over raw entries (no padding/duplication)."""
    n = len(items)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return _H0(items[0])
    k = _lpo2(n)
    return _H1(_mth(items[:k]), _mth(items[k:]))


def _entries(receipt_hashes: List[str]) -> List[bytes]:
    return [bytes.fromhex(h) for h in receipt_hashes]


def merkle_root(receipt_hashes: List[str]) -> str:
    """RFC 6962 root (tree head) over the receipt hashes. Publish/anchor this."""
    return _mth(_entries(receipt_hashes)).hex()


def _path(m: int, items: List[bytes]) -> List[bytes]:
    n = len(items)
    if n == 1:
        return []
    k = _lpo2(n)
    if m < k:
        return _path(m, items[:k]) + [_mth(items[k:])]
    return _path(m - k, items[k:]) + [_mth(items[:k])]


def inclusion_proof(receipt_hashes: List[str], index: int) -> List[str]:
    """RFC 6962 inclusion proof (list of sibling hashes, ~log2 N of them)."""
    return [p.hex() for p in _path(index, _entries(receipt_hashes))]


def _verify_inclusion(receipt_hash, index, tree_size, proof, root):
    if index < 0 or index >= tree_size:
        return False
    fn, sn = index, tree_size - 1
    r = _H0(bytes.fromhex(receipt_hash))
    for p_hex in proof:
        if sn == 0:
            return False
        p = bytes.fromhex(p_hex)
        if (fn & 1) or (fn == sn):
            r = _H1(p, r)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _H1(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root


def verify_inclusion(receipt_hash: str, index: int, tree_size: int,
                     proof: List[str], root: str) -> bool:
    """Verify receipt at `index` is in a log of `tree_size` entries (RFC 6962).
    Returns False (never raises) on malformed input."""
    try:
        return _verify_inclusion(receipt_hash, index, tree_size, proof, root)
    except Exception:
        return False


def _subproof(m: int, items: List[bytes], b: bool) -> List[bytes]:
    n = len(items)
    if m == n:
        return [] if b else [_mth(items)]
    k = _lpo2(n)
    if m <= k:
        return _subproof(m, items[:k], b) + [_mth(items[k:])]
    return _subproof(m - k, items[k:], False) + [_mth(items[:k])]


def consistency_proof(receipt_hashes: List[str], old_size: int) -> List[str]:
    """RFC 6962 consistency proof: the log of `old_size` entries is a prefix of
    the current log (append-only). Give the auditor this + both roots."""
    n = len(receipt_hashes)
    if old_size <= 0 or old_size > n:
        return []
    if old_size == n:
        return []
    return [p.hex() for p in _subproof(old_size, _entries(receipt_hashes), True)]


def _verify_consistency(old_size, new_size, old_root, new_root, proof):
    if old_size > new_size:
        return False
    if old_size == new_size:
        return len(proof) == 0 and old_root == new_root
    if old_size == 0:
        return len(proof) == 0
    nodes = [bytes.fromhex(p) for p in proof]
    if (old_size & (old_size - 1)) == 0:          # old_size is a power of 2
        nodes = [bytes.fromhex(old_root)] + nodes
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    if not nodes:
        return False
    fr = sr = nodes[0]
    for c in nodes[1:]:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = _H1(c, fr)
            sr = _H1(c, sr)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = _H1(sr, c)
        fn >>= 1
        sn >>= 1
    return fn == 0 and fr.hex() == old_root and sr.hex() == new_root


def verify_consistency(old_size: int, new_size: int, old_root: str,
                       new_root: str, proof: List[str]) -> bool:
    """Prove the log was ONLY APPENDED to between old_root and new_root (RFC 6962).
    If anyone rewrote/deleted a past event, this fails.
    Returns False (never raises) on malformed input."""
    try:
        return _verify_consistency(old_size, new_size, old_root, new_root, proof)
    except Exception:
        return False


# ---------------- HMAC head signing (authenticity on top of integrity) ----------------
import hmac as _hmac
import json as _json
import os as _os
import time as _time


def sign_head(root: str, secret_key: str) -> str:
    """HMAC-SHA256 over the log head. Only a holder of secret_key can produce a
    valid head signature — proves WHO sealed the log, not just that it's intact."""
    if not isinstance(root, str) or not isinstance(secret_key, str):
        raise TypeError("root and secret_key must be str")
    return _hmac.new(secret_key.encode("utf-8"), root.encode("utf-8"),
                     hashlib.sha256).hexdigest()


def verify_head(root: str, signature: str, secret_key: str) -> bool:
    """Constant-time check of a head signature. Returns False on any bad input."""
    try:
        return _hmac.compare_digest(sign_head(root, secret_key), signature)
    except Exception:
        return False


# ---------------- AuditLog: append-only log with proofs, signing, anchoring ----------------
class AuditLog:
    """Convenience wrapper: append agent actions, get the head, prove inclusion /
    consistency, sign the head, and anchor it. Salts are kept privately so payload
    commitments stay hiding; reveal (value, salt) later via `open`."""

    def __init__(self, secret_key: Optional[str] = None):
        if secret_key is not None and not isinstance(secret_key, str):
            raise TypeError("secret_key must be str or None")
        self.receipts: List[Dict[str, Any]] = []
        self.secret_key = secret_key
        self._salts: Dict[int, str] = {}
        self._payloads: Dict[int, Dict[str, Any]] = {}

    def append(self, model: str, prompt: str, response: str,
               timestamp: Optional[int] = None, salt: Optional[str] = None) -> Dict[str, Any]:
        if not all(isinstance(x, str) for x in (model, prompt, response)):
            raise TypeError("model, prompt, response must be str")
        seq = len(self.receipts)
        ts = int(timestamp) if timestamp is not None else int(_time.time())
        s = salt if salt is not None else _os.urandom(8).hex()
        prev = self.receipts[-1]["hash"] if self.receipts else ""
        rec = create_receipt(seq, model, prompt, response, ts, prev_hash=prev, salt=s)
        self.receipts.append(rec)
        self._salts[seq] = s
        self._payloads[seq] = {"model": model, "prompt": prompt, "response": response}
        return rec

    @property
    def size(self) -> int:
        return len(self.receipts)

    def head(self) -> str:
        return merkle_root([r["hash"] for r in self.receipts])

    def verify(self) -> bool:
        return verify_chain(self.receipts)

    def open(self, index: int, field: str, value: str) -> bool:
        """Selective disclosure: prove receipt `index`'s model/prompt/response == value."""
        if field not in ("model", "prompt", "response"):
            raise ValueError("field must be model|prompt|response")
        if not (0 <= index < len(self.receipts)):
            raise IndexError("index out of range")
        commit_field = {"model": "model_commit", "prompt": "input_commit",
                        "response": "output_commit"}[field]
        return open_commitment(self.receipts[index][commit_field], value, self._salts[index])

    def prove_inclusion(self, index: int) -> Dict[str, Any]:
        if not (0 <= index < len(self.receipts)):
            raise IndexError("index out of range")
        hs = [r["hash"] for r in self.receipts]
        return {"receipt_hash": hs[index], "index": index, "tree_size": len(hs),
                "proof": inclusion_proof(hs, index), "root": merkle_root(hs)}

    def prove_consistency(self, old_size: int) -> Dict[str, Any]:
        if not (0 < old_size <= len(self.receipts)):
            raise ValueError("old_size must be in 1..size")
        hs = [r["hash"] for r in self.receipts]
        return {"old_size": old_size, "new_size": len(hs),
                "old_root": merkle_root(hs[:old_size]), "new_root": merkle_root(hs),
                "proof": consistency_proof(hs, old_size)}

    def signed_head(self) -> Dict[str, str]:
        if not self.secret_key:
            raise ValueError("AuditLog has no secret_key; cannot sign")
        r = self.head()
        return {"root": r, "size": str(self.size), "signature": sign_head(r, self.secret_key)}

    # ---- anchoring: pin the head to an external append-only place ----
    def anchor(self, path: str) -> Dict[str, Any]:
        """Write the current head (+ optional signature + timestamp) to a file.
        Anchor this to something append-only (git commit, S3 Object-Lock, a tx,
        a timestamped email) so a later full-re-link is detectable."""
        rec = {"root": self.head(), "size": self.size, "anchored_at": int(_time.time())}
        if self.secret_key:
            rec["signature"] = sign_head(rec["root"], self.secret_key)
        with open(path, "w") as f:
            _json.dump(rec, f)
        return rec

    def check_against_anchor(self, path: str) -> bool:
        """True iff the log is an append-only extension of a previously anchored head
        (catches the full-re-link attack a plain chain can't)."""
        try:
            with open(path) as f:
                a = _json.load(f)
        except Exception:
            return False
        if self.secret_key and "signature" in a:
            if not verify_head(a["root"], a["signature"], self.secret_key):
                return False
        m = int(a["size"])
        if m > self.size:
            return False
        hs = [r["hash"] for r in self.receipts]
        return verify_consistency(m, self.size, a["root"], merkle_root(hs),
                                  consistency_proof(hs, m))

    def to_json(self) -> str:
        return _json.dumps({"spec": SPEC, "receipts": self.receipts})

    @staticmethod
    def from_json(s: str) -> "AuditLog":
        d = _json.loads(s)
        log = AuditLog()
        log.receipts = d["receipts"]
        return log


# ---------------- Ed25519 asymmetric signatures (RFC 8032, pure-Python, zero-dep) --
# Lets a THIRD-PARTY AUDITOR verify a signed head with only the PUBLIC key — they
# never need the operator's secret (unlike HMAC). Deterministic (RFC 8032), so the
# signature is byte-identical to Node's native crypto and to any RFC 8032 library.
_ed_q = 2 ** 255 - 19
_ed_l = 2 ** 252 + 27742317777372353535851937790883648493


def _ed_H(m): return hashlib.sha512(m).digest()
def _ed_inv(x): return pow(x, _ed_q - 2, _ed_q)
_ed_d = (-121665 * _ed_inv(121666)) % _ed_q
_ed_I = pow(2, (_ed_q - 1) // 4, _ed_q)


def _ed_xrecover(y):
    xx = (y * y - 1) * _ed_inv(_ed_d * y * y + 1)
    x = pow(xx, (_ed_q + 3) // 8, _ed_q)
    if (x * x - xx) % _ed_q != 0:
        x = (x * _ed_I) % _ed_q
    if x % 2 != 0:
        x = _ed_q - x
    return x


_ed_By = (4 * _ed_inv(5)) % _ed_q
_ed_Bx = _ed_xrecover(_ed_By)
_ed_B = [_ed_Bx % _ed_q, _ed_By % _ed_q]


def _ed_edwards(P, Q):
    x1, y1 = P; x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * _ed_inv(1 + _ed_d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _ed_inv(1 - _ed_d * x1 * x2 * y1 * y2)
    return [x3 % _ed_q, y3 % _ed_q]


def _ed_scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = _ed_scalarmult(P, e // 2)
    Q = _ed_edwards(Q, Q)
    if e & 1:
        Q = _ed_edwards(Q, P)
    return Q


def _ed_bit(h, i): return (h[i // 8] >> (i % 8)) & 1
def _ed_encodeint(y): return int(y).to_bytes(32, "little")


def _ed_encodepoint(P):
    x, y = P
    return ((y & ((1 << 255) - 1)) | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_secret_scalar(seed: bytes):
    h = _ed_H(seed)
    a = 2 ** 254 + sum(2 ** i * _ed_bit(h, i) for i in range(3, 254))
    return a, h


def ed25519_public_key(seed_hex: str) -> str:
    """Derive the 32-byte Ed25519 public key (hex) from a 32-byte seed (hex)."""
    seed = bytes.fromhex(seed_hex)
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    a, _ = _ed_secret_scalar(seed)
    return _ed_encodepoint(_ed_scalarmult(_ed_B, a)).hex()


def ed25519_sign(message: str, seed_hex: str) -> str:
    """Sign a message string; returns a 64-byte signature (hex). Deterministic."""
    seed = bytes.fromhex(seed_hex)
    m = message.encode("utf-8")
    a, h = _ed_secret_scalar(seed)
    pk = _ed_encodepoint(_ed_scalarmult(_ed_B, a))
    r = int.from_bytes(_ed_H(h[32:64] + m), "little") % _ed_l
    R = _ed_scalarmult(_ed_B, r)
    Rp = _ed_encodepoint(R)
    k = int.from_bytes(_ed_H(Rp + pk + m), "little") % _ed_l
    S = (r + k * a) % _ed_l
    return (Rp + _ed_encodeint(S)).hex()


def _ed_isoncurve(P):
    x, y = P
    return (-x * x + y * y - 1 - _ed_d * x * x * y * y) % _ed_q == 0


def _ed_decodepoint(s: bytes):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    x = _ed_xrecover(y)
    if (x & 1) != ((s[31] >> 7) & 1):
        x = _ed_q - x
    P = [x, y]
    if not _ed_isoncurve(P):
        raise ValueError("point not on curve")
    return P


def ed25519_verify(message: str, signature_hex: str, public_key_hex: str) -> bool:
    """Verify an Ed25519 signature with ONLY the public key. False on bad input."""
    try:
        s = bytes.fromhex(signature_hex)
        pk = bytes.fromhex(public_key_hex)
        if len(s) != 64 or len(pk) != 32:
            return False
        R = _ed_decodepoint(s[:32])
        A = _ed_decodepoint(pk)
        S = int.from_bytes(s[32:], "little")
        m = message.encode("utf-8")
        k = int.from_bytes(_ed_H(s[:32] + pk + m), "little") % _ed_l
        # check [S]B == R + [k]A
        lhs = _ed_scalarmult(_ed_B, S)
        rhs = _ed_edwards(R, _ed_scalarmult(A, k))
        return lhs[0] % _ed_q == rhs[0] % _ed_q and lhs[1] % _ed_q == rhs[1] % _ed_q
    except Exception:
        return False


# ---------------- FileAuditLog: durable append-only JSONL store ----------------
class FileAuditLog(AuditLog):
    """AuditLog that appends each receipt to a JSONL file immediately, so the log
    survives a crash/restart. Reloads on construction. The file keeps salts
    locally (operator's private store); the public receipts you share omit them."""

    def __init__(self, path: str, secret_key: Optional[str] = None):
        super().__init__(secret_key=secret_key)
        self.path = path
        self._load()

    def _load(self):
        try:
            with open(self.path) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    rec = _json.loads(line)
                    salt = rec.pop("_salt", None)
                    self.receipts.append(rec)
                    if salt is not None:
                        self._salts[rec["seq"]] = salt
        except FileNotFoundError:
            pass

    def append(self, model, prompt, response, timestamp=None, salt=None):
        rec = super().append(model, prompt, response, timestamp=timestamp, salt=salt)
        line = dict(rec)
        line["_salt"] = self._salts[rec["seq"]]
        with open(self.path, "a") as f:
            f.write(_json.dumps(line) + "\n")
        return rec


# convenience: random 32-byte seed for Ed25519
def gen_ed25519_seed() -> str:
    return _os.urandom(32).hex()
