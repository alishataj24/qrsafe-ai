# QR Safe: Malicious QR Detection with ML-based Risk Scoring and Pre-open Decision Support

## 1. Problem statement

QR usage is increasing in payments, menus, ads, and authentication flows. The core security problem is that the user cannot visually inspect the target URL before scanning. Attackers exploit this with phishing and redirection links. This system analyzes the decoded URL and predicts risk **before** opening.

## 2. System objective

The objective is to build an end-to-end system that:

- Processes QR-linked URLs into a structured dataset.
- Trains classification models with realistic validation.
- Provides a scanner interface that gives risk score + explanation.
- Preserves user agency by making opening optional.
- Adds authenticity checks for tampered QR scenarios.

## 3. System design & architecture

### Goal

Build a QR safety system that classifies QR destination URLs as **benign**, **suspicious**, or **malicious** before opening.

### End-to-end flow

```
[URL Sources]
   -> data/raw/url_dataset.csv
   -> Phase 1: QR generation + decode verification  (qrsafe/phase1.py)
   -> data/processed/phase1_qr_dataset.csv
   -> Phase 2: lexical + host + whois-proxy features  (qrsafe/features.py)
   -> data/processed/phase2_features.csv
   -> Phase 3: ML training + leakage checks + ablation  (qrsafe/modeling.py)
   -> models/best_model.joblib + artifacts/reports/*.csv, *.png
   -> Phase 4: decision engine — scan, classify, explain  (qrsafe/phase4.py, qrsafe/decision_engine.py)
   -> scripts/scan_qr.py + scripts/dashboard.py
   -> User decides whether to open the URL or not
   -> Phase 5: authenticity / tamper detection  (qrsafe/authenticity.py; offline evaluation)
```

**Runtime:** `scripts/scan_qr.py` and `scripts/dashboard.py` load the trained model and run **scan → classify → explain** before any navigation. **Phase 5** exercises tamper simulation on dataset QR files (see `scripts/run_phase5.py`).

### Phases (summary)

| Phase | Role |
|-------|------|
| **Phase 1** | URL dataset + QR generation/decoding validation (`phase1.py`) |
| **Phase 2** | Feature engineering — lexical, host, SSL, WHOIS-proxy (`features.py`) |
| **Phase 3** | LR / RF / SVM, metrics, confusion matrix, ROC (`modeling.py`) |
| **Phase 4** | Batch inference over QR images (`phase4.py` → `decision_engine.py`) |
| **Phase 5** | Authenticity / tamper simulation (`authenticity.py`) |

### Key modules & entrypoints

| Component | Location |
|-----------|----------|
| Phase 1 | `src/qrsafe/phase1.py` |
| Features | `src/qrsafe/features.py` |
| Modeling | `src/qrsafe/modeling.py` |
| Decision engine | `src/qrsafe/decision_engine.py` |
| Authenticity | `src/qrsafe/authenticity.py` |
| Known-HTTPS trust policy | `src/qrsafe/trust.py` |
| CLI scanner | `scripts/scan_qr.py` |
| Dashboard | `scripts/dashboard.py` |

## 4. Feasibility analysis (tools & tech stack)

### Language / platform

- **Python 3.10+** (3.11 is a good default for fast prototyping and a mature ML/security ecosystem).

### Core libraries

- **qrcode**, **pyzbar**, **Pillow** — QR creation and decode.
- **pandas** — dataset processing and feature tables.
- **scikit-learn** — LR / RF / SVM, metrics, ROC, confusion matrix.
- **tldextract** — robust domain / root-domain parsing (critical for leakage-aware splits).
- **matplotlib**, **seaborn** — report-quality plots in Phase 3.
- **streamlit** — local dashboard and upload-to-scan demo.
- **rich** — polished CLI output for scans.

### Why this is feasible

- Components are open source, mature, and reproducible.
- Local execution is practical on moderate hardware.
- The pipeline is modular: each phase can be run and tested on its own.

## 5. Methodology rigor

A major risk in cybersecurity ML is inflated performance due to leakage. QR Safe mitigates this with:

- **Duplicate URL elimination** — enforced before training.
- **No shared full domains** between train and test.
- **No shared root domains** between train and test.
- **Time-based split** — older samples for training, newer for testing (grouped by root domain).
- **Ablation study** — all features vs no-WHOIS vs no-SSL vs lexical-only vs host-only.

This makes evaluation more realistic and defensible.

## 6. Runtime behavior (scanner)

1. The QR image is decoded.
2. URL features are computed to match the trained pipeline (**including WHOIS-proxy sentinels** when no dataset row exists — same values as Phase 2 “unknown” rows).
3. The model produces a raw malicious probability; by default a **known-HTTPS trust policy** (`trust.py`) caps scores for a curated list of major registrable domains over **HTTPS** only, so household brands are not screamed as malicious purely from lexical misfire. **Raw model score** is still visible (CLI / dashboard). Disable with `python scripts/scan_qr.py --no-trust` for ablation-style evaluation.
4. The effective probability maps to a risk label (`benign`, `suspicious`, `malicious`).
5. Top contributing features are shown.
6. The user is warned for suspicious/malicious labels.
7. The URL opens only if the user confirms (CLI) or explicitly uses the open control (dashboard).

The design is security-first and user-controlled.

## 7. Implementation progress & code quality

### Progress status

| Area | Status |
|------|--------|
| Dataset + QR generation / decoding | Done |
| Feature extraction | Done |
| Training + metrics + leakage + ablation | Done |
| Scanner decision engine (classify before open) | Done |
| Authenticity / tamper module | Done |

### Representative outputs

- `artifacts/reports/phase3_metrics.csv`
- `artifacts/reports/phase3_ablation.csv`
- `artifacts/reports/phase3_leakage_report.csv`
- `artifacts/reports/dataset_quality_report.json`
- `models/best_model.joblib` (+ `models/best_model_meta.json`)

### Quality practices

- Modular design per phase.
- Explicit leakage checks (duplicate URL, no overlapping full domain, no overlapping root domain between train and test).
- Time-based split for realism.
- Ablation study for scientific rigor.
- CLI scripts per phase plus `scripts/run_all.py` for the full pipeline.

## 8. Current results

Under strict validation settings, the project avoids unrealistic near-perfect accuracy claims. Leakage checks must pass before training proceeds. Ablation and leakage reports live under `artifacts/reports/`. This favors scientific credibility over inflated headline metrics.

## 9. Demo / presentation plan

Run in this order:

1. **Validate dataset quality**

   **Windows (venv):**

   ```bat
   .\.venv\Scripts\python.exe scripts\validate_dataset.py
   ```

   **macOS / Linux:**

   ```bash
   .venv/bin/python scripts/validate_dataset.py
   ```

2. **Train / evaluate model** (requires Phase 2 features; use full pipeline if needed: `python scripts/run_all.py`)

   **Windows:**

   ```bat
   .\.venv\Scripts\python.exe scripts\run_phase3.py
   ```

   **macOS / Linux:**

   ```bash
   .venv/bin/python scripts/run_phase3.py
   ```

3. **Scan QR before open (CLI)**

   **Windows:**

   ```bat
   .\.venv\Scripts\python.exe scripts\scan_qr.py --qr artifacts\qr_images\sample_00001.png
   ```

   **macOS / Linux:**

   ```bash
   python scripts/scan_qr.py --qr artifacts/qr_images/sample_00001.png
   ```

4. **Dashboard** (upload QR + research reports)

   **Windows:**

   ```bat
   .\.venv\Scripts\python.exe -m streamlit run scripts\dashboard.py
   ```

   **macOS / Linux:**

   ```bash
   python -m streamlit run scripts/dashboard.py
   ```

   Open **http://localhost:8501**.

## 10. Viva-voce defense (technical decisions)

| # | Question | Answer |
|---|----------|--------|
| 1 | Why classify **before** opening the URL? | Security-first UX: reduces click risk; the user keeps final control. |
| 2 | Why not trust high accuracy alone? | Near-100% scores often signal leakage or trivial data. Leakage checks, time split, and hard negatives aim for realistic evaluation. |
| 3 | Why **root-domain** (grouped) split? | Stops train/test overlap on the same domain family, so generalization claims are stronger. |
| 4 | Why an **ablation** study? | Shows which feature groups matter and supports validity of the feature design. |
| 5 | Why an **authenticity** module? | URL risk and tamper/authenticity address different threats; together they make a stronger story. |
| 6 | Main **limitation**? | False positives still happen; threshold calibration and more real-world hard negatives are natural next steps. |

## 11. Limitations and next steps

**Limitations:** false positives; reliance on URL-level and proxy signals (no live network reputation required for the baseline).

**Next steps:** calibration and threshold tuning; more hard negatives; browser extension packaging; optional reputation APIs; richer explainability UX.

## 12. Conclusion

QR Safe is not only a classifier: it is a modular security pipeline with practical scanner behavior and disciplined evaluation. The core contribution is pairing implementation completeness with validation rigor suitable for defensible claims.

---

## Quick start (macOS / Linux)

Create a virtual environment and install:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e .
```

### One-command runner

```bash
chmod +x run.sh
./run.sh setup
./run.sh pipeline
./run.sh scan artifacts/qr_images/sample_00001.png
./run.sh dashboard
```

By default, `./run.sh scan` does **not** open the URL. To open automatically:

```bash
SCAN_OPEN=1 ./run.sh scan artifacts/qr_images/sample_00001.png
```

### Make

```bash
make setup
make pipeline
make scan QR=artifacts/qr_images/sample_00001.png
make dashboard
```

### Full pipeline

```bash
python scripts/run_all.py
```

### Quick start (Windows)

```bat
python -m venv .venv
.\.venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m pip install -e .
python scripts\run_all.py
```

## Main outputs

- `data/raw/url_dataset.csv`
- `data/processed/phase1_qr_dataset.csv`
- `data/processed/phase2_features.csv`
- `artifacts/reports/phase3_metrics.csv`
- `artifacts/reports/phase3_ablation.csv`
- `artifacts/reports/phase3_leakage_report.csv`
- `artifacts/reports/dataset_quality_report.json`
- `artifacts/reports/phase4_scan_results.csv`
- `artifacts/reports/phase5_authenticity_results.csv`
- `models/best_model.joblib`, `models/best_model_meta.json`

## Notes (macOS / Linux)

`pyzbar` needs the **zbar** shared library:

- macOS (Homebrew): `brew install zbar`
- Debian / Ubuntu: `sudo apt-get install libzbar0`

On Windows, install a compatible zbar build for your Python environment if decode fails (see pyzbar documentation). If your virtualenv folder is `venv` instead of `.venv`, replace `.\.venv\` with `.\venv\` in the commands above.
