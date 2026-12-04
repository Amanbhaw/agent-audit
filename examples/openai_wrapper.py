"""examples/openai_wrapper.py — wrap any OpenAI-style chat call so every call is
recorded in a tamper-evident, Ed25519-signed audit log.

Runs out of the box with a built-in STUB client (no API key needed). To use the
real OpenAI SDK, delete _StubClient and pass `openai.OpenAI()` instead — the
wrapper only needs a `.chat.completions.create(model=..., messages=...)` method.

Run: python3 examples/openai_wrapper.py
"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
import agent_audit as aa


class _StubResp:
    def __init__(self, text): self.choices = [type("C", (), {"message": type("M", (), {"content": text})})]


class _StubClient:
    """Stands in for openai.OpenAI(); deterministic so the example reproduces."""
    class chat:
        class completions:
            @staticmethod
            def create(model, messages, **kw):
                return _StubResp(f"[{model}] reply to: {messages[-1]['content']}")


def audited_chat(log: aa.AuditLog, client, model: str, messages: list, **kw) -> str:
    """Call the model and append a signed audit receipt. Returns the reply text."""
    resp = client.chat.completions.create(model=model, messages=messages, **kw)
    text = resp.choices[0].message.content
    log.append(model=model, prompt=messages[-1]["content"], response=text)
    return text


def main():
    seed = "11" * 32                      # demo seed; use aa.gen_ed25519_seed() in real use
    pub = aa.ed25519_public_key(seed)     # publish this to auditors
    log = aa.AuditLog()
    client = _StubClient()                # swap for openai.OpenAI()

    for q in ["Approve loan #901?", "Run credit check", "Final decision?"]:
        reply = audited_chat(log, client, "gpt-4o", [{"role": "user", "content": q}])
        print(f"  Q: {q!r} -> {reply!r}")

    head = log.head()
    sig = aa.ed25519_sign(head, seed)     # operator signs the sealed head
    print(f"\n  Log verifies     : {log.verify()}")
    print(f"  Head (root)      : {head[:16]}...  size={log.size}")
    print(f"  Ed25519 signature: {sig[:16]}...")
    # An independent auditor checks the signature with ONLY the public key:
    print(f"  Auditor verifies : {aa.ed25519_verify(head, sig, pub)}  (public key only, no secret)")
    # Prove ONE call to the auditor without revealing the others:
    inc = log.prove_inclusion(1)
    print(f"  Inclusion proof  : {aa.verify_inclusion(inc['receipt_hash'], inc['index'], inc['tree_size'], inc['proof'], inc['root'])}")


if __name__ == "__main__":
    main()
