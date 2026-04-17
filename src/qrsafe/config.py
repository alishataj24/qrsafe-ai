"""Project-wide paths and constants."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
ARTIFACTS_DIR = PROJECT_ROOT / "artifacts"
QR_DIR = ARTIFACTS_DIR / "qr_images"
REPORTS_DIR = ARTIFACTS_DIR / "reports"
MODELS_DIR = PROJECT_ROOT / "models"

RAW_URL_DATASET_CSV = RAW_DIR / "url_dataset.csv"
PHASE1_DATASET_CSV = PROCESSED_DIR / "phase1_qr_dataset.csv"
PHASE1_SUMMARY_TXT = PROCESSED_DIR / "phase1_summary.txt"
PHASE2_FEATURES_CSV = PROCESSED_DIR / "phase2_features.csv"
PHASE3_METRICS_CSV = REPORTS_DIR / "phase3_metrics.csv"
PHASE3_ABLATION_CSV = REPORTS_DIR / "phase3_ablation.csv"
PHASE3_LEAKAGE_REPORT_CSV = REPORTS_DIR / "phase3_leakage_report.csv"
PHASE3_CONFUSION_MATRIX_PNG = REPORTS_DIR / "phase3_confusion_matrix.png"
PHASE3_ROC_PNG = REPORTS_DIR / "phase3_roc_curve.png"
PHASE5_AUTH_REPORT_CSV = REPORTS_DIR / "phase5_authenticity_results.csv"

BEST_MODEL_FILE = MODELS_DIR / "best_model.joblib"
BEST_MODEL_META_FILE = MODELS_DIR / "best_model_meta.json"
