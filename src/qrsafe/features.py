"""Feature extraction for QR URL samples."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pandas as pd
import tldextract

from qrsafe.utils import ensure_dirs

_CACHE_DIR = Path(__file__).resolve().parents[2] / "artifacts" / "cache" / "tldextract"
_CACHE_DIR.mkdir(parents=True, exist_ok=True)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None, cache_dir=str(_CACHE_DIR))


def get_registered_domain(url: str) -> str:
    """Registrable domain (eTLD+1), lowercased; empty if parsing fails."""
    ext = _TLD_EXTRACTOR(url)
    if not ext.domain:
        return ""
    if ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return ext.domain.lower()


def runtime_whois_defaults() -> dict[str, float | int]:
    """Match Phase 2 sentinel when `observed_at` is unknown (cold scan / no dataset row).
    Uses 0 for domain age (neutral) to avoid unfairly penalising every unknown domain at runtime.
    """
    return {"whois_available": 0, "whois_domain_age_days": 0.0}


LEXICAL_FEATURES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_question_marks",
    "num_equals",
    "num_at",
    "num_digits",
    "digit_ratio",
    "special_char_ratio",
    "suspicious_keyword_hits",
]

SSL_FEATURES = ["has_https", "has_http"]

HOST_FEATURES = [
    "is_ip_host",
    "subdomain_length",
    "domain_length",
    "suffix_length",
    "subdomain_parts",
    "has_shortener_domain",
    "has_port",
    "query_param_count",
]

WHOIS_FEATURES = ["whois_available", "whois_domain_age_days"]

_SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "update",
    "password",
    "secure",
    "account",
    "bank",
    "wallet",
    "seed",
    "claim",
    "bonus",
    "urgent",
    "billing",
    "support",
    "recovery",
}

_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
}


@dataclass
class Phase2Config:
    phase1_dataset_csv: Path
    output_features_csv: Path


def _safe_div(a: float, b: float) -> float:
    return a / b if b else 0.0


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract_lexical_features(url: str) -> dict[str, float | int]:
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    path = parsed.path
    query = parsed.query

    digits = sum(ch.isdigit() for ch in url)
    letters = sum(ch.isalpha() for ch in url)
    special = len(url) - digits - letters

    tokens = re.split(r"[^a-zA-Z0-9]+", url.lower())
    tokens = [t for t in tokens if t]
    suspicious_hits = sum(1 for t in tokens if t in _SUSPICIOUS_KEYWORDS)

    return {
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_question_marks": url.count("?"),
        "num_equals": url.count("="),
        "num_at": url.count("@"),
        "num_digits": digits,
        "digit_ratio": _safe_div(digits, len(url)),
        "special_char_ratio": _safe_div(special, len(url)),
        "suspicious_keyword_hits": suspicious_hits,
        "has_https": int(parsed.scheme.lower() == "https"),
        "has_http": int(parsed.scheme.lower() == "http"),
    }


def extract_host_features(url: str) -> dict[str, float | int]:
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    extracted = _TLD_EXTRACTOR(url)

    query_map = parse_qs(parsed.query)

    has_port = int(":" in host)
    host_no_port = host.split(":", 1)[0]

    return {
        "is_ip_host": int(_is_ip(host_no_port)),
        "subdomain_length": len(extracted.subdomain),
        "domain_length": len(extracted.domain),
        "suffix_length": len(extracted.suffix),
        "subdomain_parts": len([p for p in extracted.subdomain.split(".") if p]),
        "has_shortener_domain": int(host_no_port in _SHORTENER_DOMAINS),
        "has_port": has_port,
        "query_param_count": len(query_map),
    }


def _whois_proxy_features(observed_at: str) -> dict[str, float | int]:
    ts = pd.to_datetime(observed_at, errors="coerce", utc=True)
    if pd.isna(ts):
        return {"whois_available": 0, "whois_domain_age_days": -1.0}

    now = datetime.now(timezone.utc)
    age_days = (now - ts.to_pydatetime()).days
    if age_days < 0:
        age_days = 0
    return {"whois_available": 1, "whois_domain_age_days": float(age_days)}


def build_feature_dataset(config: Phase2Config) -> pd.DataFrame:
    df = pd.read_csv(config.phase1_dataset_csv)

    rows = []
    generated_at = datetime.now(timezone.utc).isoformat()
    for row in df.itertuples(index=False):
        lex = extract_lexical_features(row.url)
        host = extract_host_features(row.url)
        whois = _whois_proxy_features(str(getattr(row, "observed_at", "")))

        merged = {
            "sample_id": row.sample_id,
            "url": row.url,
            "label": row.label,
            "source": getattr(row, "source", "unknown"),
            "difficulty": getattr(row, "difficulty", "standard"),
            "observed_at": getattr(row, "observed_at", generated_at),
            "root_domain": getattr(row, "root_domain", ""),
            "full_domain": getattr(row, "full_domain", ""),
            "decode_ok": int(bool(row.decode_ok)),
            "roundtrip_ok": int(bool(row.roundtrip_ok)),
            "generated_at": generated_at,
        }
        merged.update(lex)
        merged.update(host)
        merged.update(whois)
        rows.append(merged)

    features_df = pd.DataFrame(rows)
    ensure_dirs(config.output_features_csv.parent)
    features_df.to_csv(config.output_features_csv, index=False)
    return features_df
