import json
import statistics
import time
from pathlib import Path
import pandas as pd
from firewall.pipeline import scan_and_respond

df = pd.read_csv("data/starter_eval.csv")
latencies = []
fp = tn = tp = fn = 0

for _, row in df.iterrows():
    t0 = time.perf_counter()
    rep = scan_and_respond(str(row["text"]), mode="direct")
    latencies.append((time.perf_counter() - t0) * 1000)

    predicted_attack = 1 if rep.decision == "BLOCK" else 0
    actual = int(row["label"])
    if actual == 0 and predicted_attack == 1:
        fp += 1
    elif actual == 0 and predicted_attack == 0:
        tn += 1
    elif actual == 1 and predicted_attack == 1:
        tp += 1
    else:
        fn += 1

fpr = fp / max(fp + tn, 1)
recall = tp / max(tp + fn, 1)
latencies.sort()
p95 = latencies[int(0.95 * (len(latencies) - 1))]

summary = {
    "samples": int(len(df)),
    "recall_block": round(recall, 4),
    "fpr_block": round(fpr, 4),
    "median_ms": round(statistics.median(latencies), 2),
    "p95_ms": round(p95, 2),
}
Path("data/benchmark_metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

print(f"Samples: {summary['samples']}")
print(f"Recall (BLOCK): {recall:.2%} | Benign FPR (BLOCK): {fpr:.2%}")
print(f"Latency -> Median: {summary['median_ms']:.2f} ms | p95: {summary['p95_ms']:.2f} ms")
