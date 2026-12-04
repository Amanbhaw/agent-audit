"""examples/langchain_callback.py — a LangChain callback handler that writes a
tamper-evident, durable (file-backed) audit receipt for every LLM call.

If LangChain is installed, `AgentAuditCallback` subclasses the real
BaseCallbackHandler. If not, it falls back to a plain class with the same
`on_llm_start`/`on_llm_end` methods, and the __main__ below simulates the two
callbacks so the example RUNS with no dependencies.

Real use:
    from langchain_openai import ChatOpenAI
    cb = AgentAuditCallback("audit.jsonl")
    llm = ChatOpenAI(model="gpt-4o", callbacks=[cb])
    ... cb.log.verify(), cb.signed_head(seed), etc.

Run: python3 examples/langchain_callback.py
"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
import agent_audit as aa

try:
    from langchain_core.callbacks import BaseCallbackHandler as _Base
    _HAS_LC = True
except Exception:
    class _Base:  # minimal stand-in so this file imports/runs without LangChain
        pass
    _HAS_LC = False


class AgentAuditCallback(_Base):
    """Logs each LLM call to a durable, tamper-evident FileAuditLog."""

    def __init__(self, path: str, model: str = "unknown"):
        self.log = aa.FileAuditLog(path)
        self.model = model
        self._prompt = ""

    def on_llm_start(self, serialized, prompts, **kw):
        self._prompt = prompts[-1] if prompts else ""
        self.model = (serialized or {}).get("name", self.model)

    def on_llm_end(self, response, **kw):
        # pull the first generation's text in a version-tolerant way
        text = ""
        try:
            text = response.generations[0][0].text
        except Exception:
            text = str(response)
        self.log.append(model=self.model, prompt=self._prompt, response=text)

    def signed_head(self, seed_hex: str) -> dict:
        head = self.log.head()
        return {"root": head, "size": self.log.size,
                "pubkey": aa.ed25519_public_key(seed_hex),
                "signature": aa.ed25519_sign(head, seed_hex)}


def main():
    path = os.path.join(os.path.dirname(__file__), "demo_audit.jsonl")
    if os.path.exists(path):
        os.remove(path)
    cb = AgentAuditCallback(path, model="gpt-4o")
    print(f"  LangChain installed: {_HAS_LC} (example runs either way)")

    # simulate two LLM calls (LangChain would call these for you)
    class _Gen:  # tiny stand-in for a LangChain LLMResult
        def __init__(self, t): self.generations = [[type("G", (), {"text": t})]]
    cb.on_llm_start({"name": "gpt-4o"}, ["Approve loan #901?"]); cb.on_llm_end(_Gen("reviewing"))
    cb.on_llm_start({"name": "gpt-4o"}, ["Final decision?"]); cb.on_llm_end(_Gen("APPROVED"))

    seed = aa.gen_ed25519_seed()
    sh = cb.signed_head(seed)
    print(f"  Receipts written : {cb.log.size} (durable at {os.path.basename(path)})")
    print(f"  Log verifies     : {cb.log.verify()}")
    print(f"  Auditor verifies : {aa.ed25519_verify(sh['root'], sh['signature'], sh['pubkey'])} (public key only)")

    # prove durability: reopen from disk, must verify + match head
    reopened = aa.FileAuditLog(path)
    print(f"  Reopened from disk: size={reopened.size}, verifies={reopened.verify()}, "
          f"same head={reopened.head() == cb.log.head()}")
    os.remove(path)


if __name__ == "__main__":
    main()
