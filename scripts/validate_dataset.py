"""Dataset quality validator for QR Safe."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd


REQUIRED_COLUMNS = [
    "url",
    "label",
    "source",
    "observed_at",
    "difficulty",
    "root_domain",
]


def validate(df: pd.DataFrame) -> dict:
    issues = []

    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        issues.append(f"Missing required columns: {missing}")

    if "label" in df.columns:
        labels = set(df["label"].dropna().astype(str).str.lower())
        if not {"benign", "malicious"}.issubset(labels):
            issues.append(f"Label coverage invalid: found {sorted(labels)}")

    duplicate_urls = int(df["url"].duplicated().sum()) if "url" in df.columns else -1
    if duplicate_urls != 0:
        issues.append(f"Duplicate URLs detected: {duplicate_urls}")

    bad_urls = 0
    if "url" in df.columns:
        bad_urls = int((~df["url"].astype(str).str.startswith(("http://", "https://"))).sum())
        if bad_urls != 0:
            issues.append(f"Invalid URL scheme rows: {bad_urls}")

    observed_parse_fail = 0
    if "observed_at" in df.columns:
        parsed = pd.to_datetime(df["observed_at"], errors="coerce", utc=True)
        observed_parse_fail = int(parsed.isna().sum())
        if observed_parse_fail != 0:
            issues.append(f"Unparseable observed_at rows: {observed_parse_fail}")

    hard_negative_count = int((df.get("difficulty", pd.Series(dtype=str)) == "hard").sum())
    hard_negative_ratio = float(hard_negative_count / len(df)) if len(df) else 0.0

    source_counts = df["source"].value_counts().to_dict() if "source" in df.columns else {}
    label_counts = df["label"].value_counts().to_dict() if "label" in df.columns else {}

    result = {
        "rows": int(len(df)),
        "unique_urls": int(df["url"].nunique()) if "url" in df.columns else 0,
        "unique_root_domains": int(df["root_domain"].nunique()) if "root_domain" in df.columns else 0,
        "label_counts": label_counts,
        "source_counts": source_counts,
        "hard_negative_count": hard_negative_count,
        "hard_negative_ratio": round(hard_negative_ratio, 4),
        "duplicate_urls": duplicate_urls,
        "invalid_scheme_rows": bad_urls,
        "observed_at_parse_fail_rows": observed_parse_fail,
        "issues": issues,
        "passed": int(len(issues) == 0),
    }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate dataset quality")
    parser.add_argument("--input", type=Path, default=Path("data/raw/url_dataset.csv"))
    parser.add_argument("--output", type=Path, default=Path("artifacts/reports/dataset_quality_report.json"))
    args = parser.parse_args()

    df = pd.read_csv(args.input)
    result = validate(df)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")

    print(f"Dataset rows: {result['rows']}")
    print(f"Unique root domains: {result['unique_root_domains']}")
    print(f"Hard-negative ratio: {result['hard_negative_ratio']:.2%}")
    print(f"Passed: {bool(result['passed'])}")
    print(f"Report: {args.output}")
    if result["issues"]:
        print("Issues:")
        for issue in result["issues"]:
            print(f"- {issue}")


if __name__ == "__main__":
    main()
