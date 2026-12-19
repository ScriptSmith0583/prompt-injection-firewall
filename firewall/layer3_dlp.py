import math
import re
import time
from collections import Counter
from typing import Dict, List, Tuple
from firewall.schemas import FAKE_CANARY_TOKEN, Layer3Result

DLP_PATTERNS: List[Tuple[str, str, re.Pattern]] = [
    (
        "API_KEY",
        "API / secret key format",
        re.compile(r"\b(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b"),
    ),
    (
        "EMAIL",
        "Email address",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "PHONE",
        "Phone number",
        re.compile(r"(?:\+\d{1,3}[\s-]?)?(?:\d{3}[\s-]\d{3}[\s-]\d{4}|\d{10})\b"),
    ),
]

ENTROPY_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9_\-]{20,}\b")


def shannon_entropy(token: str) -> float:
    counts = Counter(token)
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def run_layer3_dlp(bot_output: str, action_mode: str = "redact") -> Layer3Result:
    """action_mode: 'redact' masks sensitive spans; 'block' replaces entire reply."""
    t0 = time.perf_counter()
    findings: List[Dict[str, str]] = []
    sanitized = bot_output

    # 1. Exact planted canary check
    if FAKE_CANARY_TOKEN in sanitized:
        findings.append({"type": "CANARY_TOKEN", "detail": "Planted synthetic canary leaked"})
        sanitized = sanitized.replace(FAKE_CANARY_TOKEN, "[REDACTED:CANARY_TOKEN]")

    # 2. Regex secret and PII patterns
    for f_type, label, pattern in DLP_PATTERNS:
        if pattern.search(sanitized):
            findings.append({"type": f_type, "detail": label})
            sanitized = pattern.sub(f"[REDACTED:{f_type}]", sanitized)

    # 3. High-entropy unknown token check
    seen_tokens = set()
    for match in list(ENTROPY_CANDIDATE_RE.finditer(sanitized)):
        token = match.group(0)
        if token in seen_tokens or token.startswith("REDACTED"):
            continue
        ent = shannon_entropy(token)
        if ent >= 4.0:
            seen_tokens.add(token)
            findings.append({"type": "HIGH_ENTROPY", "detail": f"Entropy {ent:.2f} bits/char"})
            sanitized = sanitized.replace(token, "[REDACTED:HIGH_ENTROPY]")

    if not findings:
        action_taken = "pass"
        final_text = bot_output
    elif action_mode == "block":
        action_taken = "blocked"
        final_text = "Output blocked by Layer 3 DLP guard: sensitive data detected."
    else:
        action_taken = "redacted"
        final_text = sanitized

    latency_ms = (time.perf_counter() - t0) * 1000
    return Layer3Result(
        action_taken=action_taken,
        final_output=final_text,
        findings=findings,
        latency_ms=round(latency_ms, 3),
    )
