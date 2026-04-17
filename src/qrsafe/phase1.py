"""Phase 1 pipeline for building and validating QR dataset."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd
import tldextract

from qrsafe.qr_utils import decode_qr, generate_qr

_CACHE_DIR = Path(__file__).resolve().parents[2] / "artifacts" / "cache" / "tldextract"
_CACHE_DIR.mkdir(parents=True, exist_ok=True)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None, cache_dir=str(_CACHE_DIR))


@dataclass
class Phase1Config:
    benign_urls_path: Path
    malicious_urls_path: Path
    qr_output_dir: Path
    output_csv: Path
    summary_path: Path
    raw_dataset_csv: Path | None = None


def _root_domain(url: str) -> str:
    ext = _TLD_EXTRACTOR(url)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return ext.domain or urlparse(url).netloc.split(":", 1)[0].lower()


def _full_domain(url: str) -> str:
    return urlparse(url).netloc.split(":", 1)[0].lower()


def _load_urls(path: Path, label: str) -> pd.DataFrame:
    rows = []
    default_time = datetime.now(timezone.utc).isoformat()
    for line in path.read_text(encoding="utf-8").splitlines():
        url = line.strip()
        if not url or url.startswith("#"):
            continue
        rows.append(
            {
                "url": url,
                "label": label,
                "source": "manual",
                "observed_at": default_time,
                "difficulty": "standard",
            }
        )
    return pd.DataFrame(rows)


def _load_dataset(config: Phase1Config) -> pd.DataFrame:
    if config.raw_dataset_csv and config.raw_dataset_csv.exists():
        raw = pd.read_csv(config.raw_dataset_csv)
        required = {"url", "label"}
        missing = required - set(raw.columns)
        if missing:
            raise ValueError(f"raw_dataset_csv missing required columns: {sorted(missing)}")

        if "source" not in raw.columns:
            raw["source"] = "unknown"
        if "observed_at" not in raw.columns:
            raw["observed_at"] = datetime.now(timezone.utc).isoformat()
        if "difficulty" not in raw.columns:
            raw["difficulty"] = "standard"

        return raw[["url", "label", "source", "observed_at", "difficulty"]].copy()

    benign_df = _load_urls(config.benign_urls_path, "benign")
    malicious_df = _load_urls(config.malicious_urls_path, "malicious")
    return pd.concat([benign_df, malicious_df], ignore_index=True)


def _clean_dataset(df: pd.DataFrame) -> pd.DataFrame:
    clean = df.copy()
    clean["url"] = clean["url"].astype(str).str.strip()
    clean = clean[clean["url"].str.startswith(("http://", "https://"))]
    clean = clean.drop_duplicates(subset=["url"]).reset_index(drop=True)
    clean["root_domain"] = clean["url"].apply(_root_domain)
    clean["full_domain"] = clean["url"].apply(_full_domain)
    clean["sample_id"] = [f"sample_{i:05d}" for i in range(1, len(clean) + 1)]
    return clean


def build_phase1_dataset(config: Phase1Config) -> pd.DataFrame:
    dataset = _clean_dataset(_load_dataset(config))

    decoded_urls = []
    decode_ok = []
    roundtrip_ok = []
    qr_paths = []

    config.qr_output_dir.mkdir(parents=True, exist_ok=True)

    for row in dataset.itertuples(index=False):
        qr_path = config.qr_output_dir / f"{row.sample_id}.png"
        generate_qr(row.url, qr_path)

        decoded_url = ""
        did_decode = False
        is_roundtrip = False
        try:
            decoded_url = decode_qr(qr_path)
            did_decode = True
            is_roundtrip = decoded_url == row.url
        except Exception:
            decoded_url = ""

        qr_paths.append(str(qr_path))
        decoded_urls.append(decoded_url)
        decode_ok.append(did_decode)
        roundtrip_ok.append(is_roundtrip)

    dataset["qr_path"] = qr_paths
    dataset["decoded_url"] = decoded_urls
    dataset["decode_ok"] = decode_ok
    dataset["roundtrip_ok"] = roundtrip_ok

    config.output_csv.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(config.output_csv, index=False)

    summary = [
        f"total_samples={len(dataset)}",
        f"benign_samples={(dataset['label'] == 'benign').sum()}",
        f"malicious_samples={(dataset['label'] == 'malicious').sum()}",
        f"decode_success_count={dataset['decode_ok'].sum()}",
        f"roundtrip_success_count={dataset['roundtrip_ok'].sum()}",
        f"unique_root_domains={dataset['root_domain'].nunique()}",
    ]
    config.summary_path.parent.mkdir(parents=True, exist_ok=True)
    config.summary_path.write_text("\n".join(summary) + "\n", encoding="utf-8")

    return dataset
