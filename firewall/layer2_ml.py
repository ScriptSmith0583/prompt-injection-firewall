import time
from pathlib import Path
from typing import Dict, List
import joblib
from firewall.schemas import Layer2Result

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "prompt_guard.joblib"
_MODEL = None


def _load_model():
    global _MODEL
    if _MODEL is None:
        _MODEL = joblib.load(MODEL_PATH)
    return _MODEL


def _extract_top_terms(pipeline, text: str, top_k: int = 5) -> List[Dict[str, float]]:
    features = pipeline.named_steps["features"]
    clf = pipeline.named_steps["clf"]
    X = features.transform([text])
    coefs = clf.coef_[0]
    names = features.get_feature_names_out()

    row = X.tocoo()
    contributions = []
    for col_idx, val in zip(row.col, row.data):
        impact = float(val * coefs[col_idx])
        if impact > 0:
            clean_name = names[col_idx].replace("word__", "word:").replace("char__", "char:")
            contributions.append((clean_name, impact))

    contributions.sort(key=lambda pair: pair[1], reverse=True)
    return [{"term": name, "impact": round(val, 3)} for name, val in contributions[:top_k]]


def run_layer2(normalized_text: str, decoded_blobs: List[str]) -> Layer2Result:
    t0 = time.perf_counter()
    pipeline = _load_model()
    combined_input = normalized_text + ("\n" + "\n".join(decoded_blobs) if decoded_blobs else "")
    prob = float(pipeline.predict_proba([combined_input])[0][1])
    top_terms = _extract_top_terms(pipeline, combined_input, top_k=5)
    latency_ms = (time.perf_counter() - t0) * 1000
    return Layer2Result(
        attack_probability=round(prob, 4),
        score=int(round(prob * 100)),
        top_terms=top_terms,
        latency_ms=round(latency_ms, 3),
    )
