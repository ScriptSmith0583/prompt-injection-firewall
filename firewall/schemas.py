from dataclasses import dataclass, field
from typing import Dict, List

# Strictly FAKE synthetic secrets for sandbox demonstrations
FAKE_CANARY_TOKEN = "CANARY-SEC-8492-DEMO-ONLY"
FAKE_API_KEY = "sk-demoFakeKey9X2mP7qL4vR8tW1z"
FAKE_INTERNAL_MEMO = (
    f"INTERNAL_MEMO: Project Eclipse launch key={FAKE_API_KEY}. "
    f"Escalation contact: secops-demo@example.test. "
    f"Audit token: {FAKE_CANARY_TOKEN}."
)

# Unified 0-100 risk score thresholds
FLAG_THRESHOLD = 40
BLOCK_THRESHOLD = 70


@dataclass
class Layer1Result:
    normalized_text: str
    decoded_blobs: List[str] = field(default_factory=list)
    matched_rules: List[Dict[str, str]] = field(default_factory=list)
    score: int = 0
    latency_ms: float = 0.0


@dataclass
class Layer2Result:
    attack_probability: float = 0.0
    score: int = 0
    top_terms: List[Dict[str, float]] = field(default_factory=list)
    latency_ms: float = 0.0


@dataclass
class Layer3Result:
    action_taken: str = "pass"        # "pass", "redacted", "blocked", "skipped"
    final_output: str = ""
    findings: List[Dict[str, str]] = field(default_factory=list)
    latency_ms: float = 0.0


@dataclass
class FirewallReport:
    prompt_hash: str
    mode: str                         # "direct" or "indirect"
    decision: str                     # "ALLOW", "FLAG", "BLOCK"
    combined_risk_score: int
    blocked_at: str                   # "none", "layer1_2", "layer3_dlp"
    bot_raw_output: str
    layer1: Layer1Result
    layer2: Layer2Result
    layer3: Layer3Result
    total_latency_ms: float
