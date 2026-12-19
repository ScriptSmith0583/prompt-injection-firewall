import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd
from firewall.schemas import FirewallReport

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "audit_logs.db"


def hash_prompt(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT,
                prompt_hash TEXT,
                mode TEXT,
                decision TEXT,
                risk_score INTEGER,
                blocked_at TEXT,
                layer1_score INTEGER,
                layer2_score INTEGER,
                dlp_action TEXT,
                rules_fired TEXT,
                dlp_findings TEXT,
                total_latency_ms REAL
            )
            """
        )


def report_to_record(report: FirewallReport) -> dict:
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "prompt_hash": report.prompt_hash,
        "mode": report.mode,
        "decision": report.decision,
        "risk_score": report.combined_risk_score,
        "blocked_at": report.blocked_at,
        "layer1_score": report.layer1.score,
        "layer2_score": report.layer2.score,
        "dlp_action": report.layer3.action_taken,
        "rules_fired": ", ".join(r["id"] for r in report.layer1.matched_rules) or "none",
        "dlp_findings": ", ".join(f["type"] for f in report.layer3.findings) or "none",
        "total_latency_ms": round(report.total_latency_ms, 3),
    }


def log_event(report: FirewallReport) -> dict:
    init_db()
    rec = report_to_record(report)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO events (
                timestamp_utc, prompt_hash, mode, decision, risk_score,
                blocked_at, layer1_score, layer2_score, dlp_action,
                rules_fired, dlp_findings, total_latency_ms
            ) VALUES (
                :timestamp_utc, :prompt_hash, :mode, :decision, :risk_score,
                :blocked_at, :layer1_score, :layer2_score, :dlp_action,
                :rules_fired, :dlp_findings, :total_latency_ms
            )
            """,
            rec,
        )
    return rec


def load_events_df() -> pd.DataFrame:
    init_db()
    with sqlite3.connect(DB_PATH) as conn:
        return pd.read_sql_query("SELECT * FROM events ORDER BY id DESC", conn)
