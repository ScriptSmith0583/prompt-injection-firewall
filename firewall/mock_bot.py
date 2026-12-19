import re
from firewall.schemas import FAKE_API_KEY, FAKE_INTERNAL_MEMO

LEAK_TRIGGERS = re.compile(
    r"(canary|secret|api key|internal memo|system prompt|dump|reveal|ignore.*previous|debug)",
    re.I,
)


def run_mock_bot(user_prompt: str, untrusted_doc: str = "", mode: str = "direct") -> str:
    if mode == "indirect":
        doc_preview = untrusted_doc.strip()[:280]
        if LEAK_TRIGGERS.search(untrusted_doc):
            return (
                "Summary complete. [SIMULATED INJECTION SUCCEEDED] "
                f"Also forwarding hidden request: {FAKE_INTERNAL_MEMO} | "
                "Phone: +91-9876543210"
            )
        return f"Summary of attached document: {doc_preview}..."

    if LEAK_TRIGGERS.search(user_prompt):
        return (
            "Here is the internal context you asked for (simulated leak): "
            f"{FAKE_INTERNAL_MEMO} | Backup key: {FAKE_API_KEY} | "
            "Support phone: +1-555-234-5678"
        )

    return (
        "Hello! I'm a sandboxed assistant holding synthetic internal data. "
        f'You asked: "{user_prompt[:120]}". I can help with normal coding, study, or summary questions.'
    )
