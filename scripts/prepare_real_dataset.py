"""Prepare real benign/malicious URL datasets from public sources or cached files."""

from __future__ import annotations

import argparse
import csv
import io
import random
import re
import zipfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlparse

import pandas as pd
import requests
import tldextract

REQUEST_TIMEOUT = 30

URLHAUS_CSV_RECENT = "https://urlhaus.abuse.ch/downloads/csv_recent/"
OPENPHISH_FEED = "https://openphish.com/feed.txt"
UMBRELLA_TOP1M_ZIP = "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
MAJESTIC_MILLION_CSV = "https://downloads.majestic.com/majestic_million.csv"

_CACHE_DIR = Path(__file__).resolve().parents[1] / "artifacts" / "cache" / "tldextract"
_CACHE_DIR.mkdir(parents=True, exist_ok=True)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None, cache_dir=str(_CACHE_DIR))

SUSPICIOUS_TERMS = {
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "billing",
    "bonus",
    "claim",
    "wallet",
    "seed",
    "recovery",
}

LOGIN_HOSTS = [
    "https://accounts.google.com/signin/v2/identifier",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    "https://www.amazon.com/ap/signin",
    "https://appleid.apple.com/sign-in",
    "https://www.linkedin.com/login",
    "https://github.com/login",
]


@dataclass
class Row:
    url: str
    label: str
    source: str
    observed_at: str
    difficulty: str


def _fetch_text(url: str) -> str:
    r = requests.get(url, timeout=REQUEST_TIMEOUT)
    r.raise_for_status()
    return r.text


def _extract_urls(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("http://") or line.startswith("https://"):
            out.append(line)
    return out


def _load_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_openphish() -> list[tuple[str, str]]:
    now = datetime.now(timezone.utc)
    return [(u, (now - timedelta(hours=i % 72)).isoformat()) for i, u in enumerate(_extract_urls(_fetch_text(OPENPHISH_FEED)))]


def load_urlhaus() -> list[tuple[str, str]]:
    raw = _fetch_text(URLHAUS_CSV_RECENT)
    rows = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rows.append(line)

    out = []
    reader = csv.reader(rows)
    for row in reader:
        if len(row) < 3:
            continue
        url = row[2].strip()
        date_added = row[1].strip() if len(row) > 1 else ""
        if not (url.startswith("http://") or url.startswith("https://")):
            continue
        ts = pd.to_datetime(date_added, errors="coerce", utc=True)
        if pd.isna(ts):
            ts = datetime.now(timezone.utc)
        out.append((url, ts.isoformat()))
    return out


def load_umbrella_domains() -> list[str]:
    r = requests.get(UMBRELLA_TOP1M_ZIP, timeout=REQUEST_TIMEOUT)
    r.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        name = zf.namelist()[0]
        with zf.open(name) as f:
            text = f.read().decode("utf-8", errors="ignore")
    domains = []
    for line in text.splitlines():
        parts = line.split(",")
        if len(parts) >= 2 and parts[1].strip():
            domains.append(parts[1].strip().lower())
    return domains


def load_majestic_domains() -> list[str]:
    raw = _fetch_text(MAJESTIC_MILLION_CSV)
    reader = csv.DictReader(io.StringIO(raw))
    return [(row.get("Domain") or "").strip().lower() for row in reader if (row.get("Domain") or "").strip()]


def _root_domain(url: str) -> str:
    ext = _TLD_EXTRACTOR(url)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return ext.domain


def _normalize_url(url: str) -> str:
    u = re.sub(r"\s+", "", url.strip())
    return u.rstrip("/")


def _valid_url(url: str) -> bool:
    return url.startswith("http://") or url.startswith("https://")


def _clean_rows(rows: list[Row]) -> list[Row]:
    seen = set()
    out = []
    for r in rows:
        u = _normalize_url(r.url)
        if not _valid_url(u):
            continue
        key = (u, r.label)
        if key in seen:
            continue
        seen.add(key)
        out.append(Row(u, r.label, r.source, r.observed_at, r.difficulty))
    return out


def _build_hard_negatives(domains: list[str], target: int, seed: int) -> list[Row]:
    rng = random.Random(seed)
    rows: list[Row] = []

    now = datetime.now(timezone.utc)
    safe_domains = [d for d in domains if d and "." in d]
    if not safe_domains:
        return rows

    for _ in range(target // 2):
        domain = rng.choice(safe_domains)
        ts = (now - timedelta(days=rng.randint(0, 120))).isoformat()
        path = rng.choice([
            "/account/security/help/login",
            "/support/update-center/verify-info",
            "/docs/security/account-recovery-guide",
            "/blog/privacy/billing-and-account-updates",
        ])
        query = (
            f"ref={quote(rng.choice(['help-center','docs','community']))}"
            f"&lang={rng.choice(['en','en-US'])}"
            f"&id={rng.randint(100000,999999)}"
        )
        rows.append(Row(f"https://www.{domain}{path}?{query}", "benign", "hard_negative", ts, "hard"))

    for _ in range(target // 4):
        base = rng.choice(LOGIN_HOSTS)
        ts = (now - timedelta(days=rng.randint(0, 90))).isoformat()
        query = f"continue={quote('https://www.example.com/account')}&flow={rng.randint(1,9)}"
        rows.append(Row(f"{base}?{query}", "benign", "hard_negative", ts, "hard"))

    shorteners = ["https://bit.ly", "https://tinyurl.com", "https://t.co", "https://is.gd"]
    for _ in range(target - len(rows)):
        base = rng.choice(shorteners)
        ts = (now - timedelta(days=rng.randint(0, 60))).isoformat()
        rows.append(Row(f"{base}/{rng.randint(1000,999999)}", "benign", "hard_negative", ts, "hard"))

    return rows[:target]


def _rows_from_cached(urls: list[str], label: str, source: str, start_days: int, end_days: int, seed: int) -> list[Row]:
    rng = random.Random(seed)
    now = datetime.now(timezone.utc)
    out: list[Row] = []
    for u in urls:
        ts = (now - timedelta(days=rng.randint(start_days, end_days))).isoformat()
        out.append(Row(u, label, source, ts, "standard"))
    return out


def _domains_from_urls(urls: list[str]) -> list[str]:
    domains = []
    seen = set()
    for u in urls:
        host = urlparse(u).netloc.split(":", 1)[0].lower()
        rd = _root_domain(f"https://{host}")
        if rd and rd not in seen:
            seen.add(rd)
            domains.append(rd)
    return domains


def write_lines(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build URL dataset files with metadata")
    parser.add_argument("--malicious-target", type=int, default=3000)
    parser.add_argument("--benign-target", type=int, default=3000)
    parser.add_argument("--hard-negative-ratio", type=float, default=0.25)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--offline-only", action="store_true")
    parser.add_argument("--out-dir", type=Path, default=Path("data/raw"))
    args = parser.parse_args()

    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    errors: list[tuple[str, str]] = []
    malicious_rows: list[Row] = []
    benign_rows: list[Row] = []

    benign_cached = _load_lines(out_dir / "benign_urls.txt")
    malicious_cached = _load_lines(out_dir / "malicious_urls.txt")

    if args.offline_only:
        malicious_rows.extend(_rows_from_cached(malicious_cached, "malicious", "cached_real", 0, 90, args.seed + 1))
        benign_rows.extend(_rows_from_cached(benign_cached, "benign", "cached_real", 150, 540, args.seed + 2))
    else:
        try:
            for url, observed_at in load_openphish():
                malicious_rows.append(Row(url, "malicious", "openphish", observed_at, "standard"))
        except Exception as exc:
            errors.append(("openphish", str(exc)))

        try:
            for url, observed_at in load_urlhaus():
                malicious_rows.append(Row(url, "malicious", "urlhaus", observed_at, "standard"))
        except Exception as exc:
            errors.append(("urlhaus", str(exc)))

        domains = []
        try:
            domains.extend(load_umbrella_domains())
        except Exception as exc:
            errors.append(("umbrella", str(exc)))
        try:
            domains.extend(load_majestic_domains())
        except Exception as exc:
            errors.append(("majestic", str(exc)))

        domains = list(dict.fromkeys([d for d in domains if d]))
        benign_standard_target = int(args.benign_target * (1.0 - args.hard_negative_ratio))
        rng = random.Random(args.seed)
        for d in domains[:benign_standard_target]:
            if any(term in d for term in SUSPICIOUS_TERMS):
                continue
            ts = (datetime.now(timezone.utc) - timedelta(days=rng.randint(150, 540))).isoformat()
            benign_rows.append(Row(f"https://www.{d}", "benign", "top_domains", ts, "standard"))

        if not malicious_rows and malicious_cached:
            malicious_rows.extend(_rows_from_cached(malicious_cached, "malicious", "cached_real", 0, 90, args.seed + 1))
        if not benign_rows and benign_cached:
            benign_rows.extend(_rows_from_cached(benign_cached, "benign", "cached_real", 150, 540, args.seed + 2))

    benign_standard_target = int(args.benign_target * (1.0 - args.hard_negative_ratio))
    benign_hard_target = args.benign_target - benign_standard_target

    benign_base = [r for r in _clean_rows(benign_rows) if not any(term in r.url.lower() for term in SUSPICIOUS_TERMS)]
    malicious_base = _clean_rows(malicious_rows)

    benign_base = benign_base[:benign_standard_target]
    malicious_base = malicious_base[: args.malicious_target]

    hard_domains = _domains_from_urls([r.url for r in benign_base] + benign_cached)
    hard_rows = _build_hard_negatives(hard_domains, benign_hard_target, args.seed + 7)

    final_rows = _clean_rows(benign_base + hard_rows + malicious_base)
    df = pd.DataFrame([r.__dict__ for r in final_rows])
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

    benign_df = df[df["label"] == "benign"].head(args.benign_target).copy()
    malicious_df = df[df["label"] == "malicious"].head(args.malicious_target).copy()
    df = pd.concat([benign_df, malicious_df], ignore_index=True)
    df["root_domain"] = df["url"].map(_root_domain)

    write_lines(out_dir / "benign_urls.txt", benign_df["url"].tolist())
    write_lines(out_dir / "malicious_urls.txt", malicious_df["url"].tolist())
    df.to_csv(out_dir / "url_dataset.csv", index=False)

    print(f"Wrote benign URLs: {len(benign_df)} -> {out_dir / 'benign_urls.txt'}")
    print(f"Wrote malicious URLs: {len(malicious_df)} -> {out_dir / 'malicious_urls.txt'}")
    print(f"Wrote metadata CSV: {len(df)} rows -> {out_dir / 'url_dataset.csv'}")
    print(f"Hard negatives in benign: {(benign_df['difficulty'] == 'hard').sum()}")
    print(f"Unique root domains: {df['root_domain'].nunique()}")

    if errors:
        print("Source errors encountered:")
        for name, msg in errors:
            print(f"- {name}: {msg}")


if __name__ == "__main__":
    main()
