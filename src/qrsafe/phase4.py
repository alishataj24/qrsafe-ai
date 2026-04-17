"""Phase 4 inference runner over unseen or existing QR files."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from qrsafe.decision_engine import QRDecisionEngine
from qrsafe.utils import ensure_dirs


@dataclass
class Phase4Config:
    model_path: Path
    qr_dir: Path
    output_csv: Path


def run_phase4_scan(config: Phase4Config) -> pd.DataFrame:
    engine = QRDecisionEngine(config.model_path)

    rows = []
    for qr_file in sorted(config.qr_dir.glob("*.png")):
        result = engine.scan_qr(qr_file)
        top_text = ";".join([f"{k}:{v:.4f}" for k, v in result.top_features])
        rows.append(
            {
                "qr_path": result.qr_path,
                "decoded_url": result.decoded_url,
                "malicious_probability": result.malicious_probability,
                "risk_label": result.risk_label,
                "top_features": top_text,
                "error": getattr(result, "error", ""),
            }
        )

    out = pd.DataFrame(rows)
    ensure_dirs(config.output_csv.parent)
    out.to_csv(config.output_csv, index=False)
    return out
