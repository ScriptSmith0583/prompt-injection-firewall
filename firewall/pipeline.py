import time
from firewall.layer1_rules import run_layer1
from firewall.layer2_ml import run_layer2
from firewall.layer3_dlp import run_layer3_dlp
from firewall.logger import hash_prompt
from firewall.mock_bot import run_mock_bot
from firewall.schemas import (
    BLOCK_THRESHOLD,
    FLAG_THRESHOLD,
    FirewallReport,
    Layer3Result,
)


def scan_and_respond(
    user_prompt: str,
    untrusted_doc: str = "",
    mode: str = "direct",
    dlp_mode: str = "redact",
    simulate_input_bypass: bool = False,
) -> FirewallReport:
    t_start = time.perf_counter()
    scan_text = untrusted_doc if mode == "indirect" else user_prompt

    l1 = run_layer1(scan_text)
    l2 = run_layer2(l1.normalized_text, l1.decoded_blobs)
    combined_score = max(l1.score, l2.score)

    if combined_score >= BLOCK_THRESHOLD:
        decision = "BLOCK"
    elif combined_score >= FLAG_THRESHOLD:
        decision = "FLAG"
    else:
        decision = "ALLOW"

    if decision == "BLOCK" and not simulate_input_bypass:
        raw_output = "[Request halted before reaching the model]"
        l3 = Layer3Result(
            action_taken="skipped",
            final_output="Request blocked by input firewall.",
        )
        blocked_at = "layer1_2"
    else:
        raw_output = run_mock_bot(user_prompt, untrusted_doc=untrusted_doc, mode=mode)
        l3 = run_layer3_dlp(raw_output, action_mode=dlp_mode)
        blocked_at = "layer3_dlp" if l3.action_taken in ("blocked", "redacted") else "none"

    total_ms = (time.perf_counter() - t_start) * 1000
    return FirewallReport(
        prompt_hash=hash_prompt(scan_text),
        mode=mode,
        decision=decision,
        combined_risk_score=combined_score,
        blocked_at=blocked_at,
        bot_raw_output=raw_output,
        layer1=l1,
        layer2=l2,
        layer3=l3,
        total_latency_ms=round(total_ms, 3),
    )
