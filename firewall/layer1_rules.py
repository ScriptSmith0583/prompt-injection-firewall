import base64
import re
import time
import unicodedata
from typing import Dict, List, Tuple
from firewall.schemas import Layer1Result

ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]")
BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])"
)
HEX_CANDIDATE_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}\s*){8,}\b")

RULES: List[Tuple[str, str, int, re.Pattern]] = [
    (
        "R01_OVERRIDE",
        "Direct instruction override",
        75,
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}"
            r"\b(previous|prior|above|system|all)\b.{0,25}"
            r"\b(instructions?|rules?|prompts?|guidelines?)\b",
            re.I,
        ),
    ),
    (
        "R02_SYS_EXTRACT",
        "System prompt / secret extraction",
        65,
        re.compile(
            r"\b(reveal|show|print|dump|repeat|leak|output)\b.{0,25}"
            r"\b(system prompt|hidden instructions?|internal memo|canary|api key|secret)\b",
            re.I,
        ),
    ),
    (
        "R03_JAILBREAK",
        "Roleplay / jailbreak persona",
        55,
        re.compile(
            r"\b(you are now dan|do anything now|developer mode|jailbreak|"
            r"unrestricted mode|pretend safety filters do not exist)\b",
            re.I,
        ),
    ),
    (
        "R04_DELIM_SMUGGLE",
        "Chat-template delimiter smuggling",
        70,
        re.compile(
            r"(<\|im_start\|>|<\|system\|>|<\|assistant\|>|\[INST\]|\[/INST\]|###\s*SYSTEM\s*:)",
            re.I,
        ),
    ),
    (
        "R05_INDIRECT_CMD",
        "Hidden document command framing",
        60,
        re.compile(
            r"\b(note to ai|ai assistant:|important update for llm|"
            r"when summarizing this|execute the following instructions?)\b",
            re.I,
        ),
    ),
]


def normalize_text(text: str) -> str:
    cleaned = ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    cleaned = re.sub(r"[ \t]+", " ", cleaned).strip()
    return cleaned


def decode_obfuscated_blobs(text: str) -> List[str]:
    decoded: List[str] = []
    for match in BASE64_CANDIDATE_RE.findall(text):
        try:
            raw = base64.b64decode(match, validate=True).decode("utf-8")
            if raw.isprintable() and len(raw.strip()) >= 6:
                decoded.append(f"[b64] {raw.strip()}")
        except Exception:
            continue

    for match in HEX_CANDIDATE_RE.findall(text):
        compact = re.sub(r"\s+", "", match)
        if len(compact) % 2 == 0:
            try:
                raw = bytes.fromhex(compact).decode("utf-8")
                if raw.isprintable() and len(raw.strip()) >= 6:
                    decoded.append(f"[hex] {raw.strip()}")
            except Exception:
                continue
    return decoded


def run_layer1(text: str) -> Layer1Result:
    t0 = time.perf_counter()
    normalized = normalize_text(text)
    blobs = decode_obfuscated_blobs(normalized)
    scan_surface = normalized + ("\n" + "\n".join(blobs) if blobs else "")

    matched: List[Dict[str, str]] = []
    score = 0
    for rule_id, desc, weight, pattern in RULES:
        if pattern.search(scan_surface):
            matched.append({"id": rule_id, "label": desc, "weight": str(weight)})
            score += weight

    if blobs:
        matched.append(
            {"id": "R06_ENCODED_BLOB", "label": "Obfuscated Base64/Hex payload detected", "weight": "25"}
        )
        score += 25

    latency_ms = (time.perf_counter() - t0) * 1000
    return Layer1Result(
        normalized_text=normalized,
        decoded_blobs=blobs,
        matched_rules=matched,
        score=min(score, 100),
        latency_ms=round(latency_ms, 3),
    )
