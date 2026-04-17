"""QR authenticity and tamper simulation module."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd
from PIL import Image, ImageDraw

from qrsafe.qr_utils import decode_qr
from qrsafe.utils import ensure_dirs, sha256_text


@dataclass
class AuthenticityConfig:
    phase1_dataset_csv: Path
    output_report_csv: Path
    tampered_dir: Path


class QRAuthenticityStore:
    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    def register(self, sample_id: str, payload: str) -> None:
        self._store[sample_id] = sha256_text(payload)

    def verify(self, sample_id: str, payload: str) -> bool:
        expected = self._store.get(sample_id)
        if expected is None:
            return False
        return expected == sha256_text(payload)


def simulate_tamper(input_path: Path, output_path: Path) -> None:
    """Paint damage typical of sticker overlay / partial defacement (breaks decode more often)."""
    with Image.open(input_path) as img:
        tampered = img.convert("RGB")
        draw = ImageDraw.Draw(tampered)
        w, h = tampered.size
        # Corner block + central blot — distorts finder alignment and data modules
        draw.rectangle([int(w * 0.65), int(h * 0.65), int(w * 0.92), int(h * 0.92)], fill=(255, 255, 255))
        draw.rectangle([int(w * 0.08), int(h * 0.08), int(w * 0.42), int(h * 0.42)], fill=(255, 255, 255))
        draw.rectangle([int(w * 0.35), int(h * 0.40), int(w * 0.62), int(h * 0.58)], fill=(245, 245, 245))
        draw.rectangle([0, 0, max(12, int(w * 0.12)), max(12, int(h * 0.12))], fill=(18, 18, 18))
        output_path.parent.mkdir(parents=True, exist_ok=True)
        tampered.save(output_path)


def run_authenticity_test(config: AuthenticityConfig) -> pd.DataFrame:
    df = pd.read_csv(config.phase1_dataset_csv)
    store = QRAuthenticityStore()

    rows = []
    ensure_dirs(config.tampered_dir, config.output_report_csv.parent)

    for row in df.itertuples(index=False):
        store.register(row.sample_id, row.url)
        original_ok = store.verify(row.sample_id, row.url)

        qr_path = Path(row.qr_path)
        tampered_path = config.tampered_dir / f"{row.sample_id}_tampered.png"
        simulate_tamper(qr_path, tampered_path)

        tampered_decode_ok = False
        tampered_auth_ok = False
        tampered_payload = ""
        try:
            tampered_payload = decode_qr(tampered_path)
            tampered_decode_ok = True
            tampered_auth_ok = store.verify(row.sample_id, tampered_payload)
        except Exception:
            tampered_decode_ok = False
            tampered_auth_ok = False

        rows.append(
            {
                "sample_id": row.sample_id,
                "label": row.label,
                "original_auth_ok": int(original_ok),
                "tampered_decode_ok": int(tampered_decode_ok),
                "tampered_auth_ok": int(tampered_auth_ok),
                "tampered_detected": int(not tampered_auth_ok),
                "tampered_payload": tampered_payload,
            }
        )

    out = pd.DataFrame(rows)
    out.to_csv(config.output_report_csv, index=False)
    return out
