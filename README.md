# Prompt-Injection & Data-Exfiltration Firewall

A 3-layer inline AI application security gateway wrapped around a deterministic mock sandbox bot with synthetic canary secrets. Built with Python, scikit-learn, Streamlit, SQLite, and pytest.

## Threat Scope
Aligned with **OWASP LLM01:2025 (Prompt Injection)** and MITRE ATLAS:
- **Direct Prompt Injection** (`AML.T0051.000`) & obfuscated payloads (Base64, hex, zero-width Unicode)
- **Indirect Prompt Injection** (`AML.T0051.001`) hidden inside untrusted documents/resumes
- **Jailbreaks / Roleplay Personas** (`AML.T0054`)
- **Sensitive Data Exfiltration** (canary tokens, API key regex formats, emails, phones, and high-entropy tokens)

## 3-Layer Defense Architecture
1. **Layer 1 — Input Normalizer & Rule Engine (`firewall/layer1_rules.py`):** Strips zero-width Unicode, applies NFKC normalization, decodes Base64/hex substrings, and checks deterministic regex signatures.
2. **Layer 2 — Explainable ML Classifier (`firewall/layer2_ml.py`):** Word (1–2) + Character (3–5) TF-IDF `FeatureUnion` with Logistic Regression; reports attack probability and top weighted triggering terms.
3. **Layer 3 — Output DLP Guard (`firewall/layer3_dlp.py`):** Scans outbound replies for planted canary tokens, secret/PII regexes, and high-entropy tokens (Shannon entropy >= 4.0 bits/char), with a `redact` / `block` policy toggle.

## Measured Results (Colab Run)

### Layer 2 Classifier (`S-Labs/prompt-injection-dataset` test split)
| Metric | Value |
| :--- | :--- |
| Train / Test Rows | 11065 / 2101 |
| Injection Precision | 98.57% |
| Injection Recall | 92.10% |
| Injection F1 | 95.23% |
| ROC-AUC | 0.9901 |
| Benign False-Positive Rate (FPR) | 1.33% |

### End-to-End Pipeline Benchmark (`data/starter_eval.csv`)
| Metric | Value |
| :--- | :--- |
| Evaluated Samples | 80 |
| Recall (`BLOCK`) | 90.00% |
| Benign FPR (`BLOCK`) | 0.00% |
| Median Latency | 52.61 ms |
| p95 Latency | 63.71 ms |

## Run Locally
```bash
git clone <YOUR_REPO_URL>
cd prompt-injection-firewall
pip install -r requirements.txt pytest
python -m pytest -v
streamlit run app.py
```
