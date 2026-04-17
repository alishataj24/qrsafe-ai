"""Model training and evaluation logic."""

from __future__ import annotations

import os
import json
from dataclasses import dataclass
from pathlib import Path
import tempfile

# Force headless Matplotlib backend (avoids macOS AppKit aborts in sandboxed/headless runs)
os.environ.setdefault("MPLBACKEND", "Agg")
os.environ.setdefault("MPLCONFIGDIR", str(Path(tempfile.gettempdir()) / "qrsafe-matplotlib"))

import joblib
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    auc,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_curve,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC

from qrsafe.features import HOST_FEATURES, LEXICAL_FEATURES, SSL_FEATURES, WHOIS_FEATURES
from qrsafe.utils import ensure_dirs


@dataclass
class Phase3Config:
    features_csv: Path
    model_output_path: Path
    model_meta_output_path: Path
    metrics_output_csv: Path
    ablation_output_csv: Path
    leakage_report_csv: Path
    confusion_matrix_png: Path
    roc_curve_png: Path
    random_state: int = 42


def _candidate_feature_columns(df: pd.DataFrame) -> list[str]:
    excluded = {
        "sample_id",
        "url",
        "label",
        "source",
        "difficulty",
        "observed_at",
        "generated_at",
        "root_domain",
        "full_domain",
        "decode_ok",
        "roundtrip_ok",
    }
    return [c for c in df.columns if c not in excluded]


def _build_model(model_name: str) -> Pipeline:
    if model_name == "logistic_regression":
        return Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=2000, random_state=42)),
            ]
        )
    if model_name == "random_forest":
        return Pipeline(
            steps=[
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=300,
                        max_depth=None,
                        min_samples_split=2,
                        random_state=42,
                        n_jobs=-1,
                    ),
                ),
            ]
        )
    if model_name == "svm":
        return Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                ("clf", SVC(kernel="rbf", probability=True, random_state=42)),
            ]
        )
    raise ValueError(f"Unknown model {model_name}")


def _time_group_split(df: pd.DataFrame, test_size: float = 0.25) -> tuple[pd.Index, pd.Index, pd.Timestamp]:
    if "root_domain" not in df.columns:
        raise ValueError("Missing root_domain column for leakage-safe split")
    if "observed_at" not in df.columns:
        raise ValueError("Missing observed_at column for time-based split")

    temp = df.copy()
    temp["observed_at"] = pd.to_datetime(temp["observed_at"], errors="coerce", utc=True)
    temp["observed_at"] = temp["observed_at"].fillna(pd.Timestamp("2025-01-01", tz="UTC"))
    temp["target"] = (temp["label"] == "malicious").astype(int)

    groups = (
        temp.groupby("root_domain", as_index=False)
        .agg(group_time=("observed_at", "max"), n=("target", "size"))
        .sort_values("group_time")
        .reset_index(drop=True)
    )

    n_groups = len(groups)
    if n_groups < 4:
        raise ValueError("Not enough domains for group/time split")

    cut = max(1, int((1.0 - test_size) * n_groups))
    if cut >= n_groups:
        cut = n_groups - 1

    for delta in range(0, max(cut, n_groups - cut)):
        for c in [cut - delta, cut + delta]:
            if c <= 0 or c >= n_groups:
                continue
            train_groups = set(groups.iloc[:c]["root_domain"])
            test_groups = set(groups.iloc[c:]["root_domain"])
            train_labels = temp[temp["root_domain"].isin(train_groups)]["target"]
            test_labels = temp[temp["root_domain"].isin(test_groups)]["target"]
            if train_labels.nunique() == 2 and test_labels.nunique() == 2:
                cutoff_time = groups.iloc[c - 1]["group_time"]
                train_idx = temp[temp["root_domain"].isin(train_groups)].index
                test_idx = temp[temp["root_domain"].isin(test_groups)].index
                return train_idx, test_idx, cutoff_time

    raise ValueError("Could not produce time-based group split with both classes")


def _leakage_checks(train_df: pd.DataFrame, test_df: pd.DataFrame, full_df: pd.DataFrame) -> pd.DataFrame:
    duplicate_url_count = int(full_df["url"].duplicated().sum())
    root_overlap = sorted(set(train_df["root_domain"]) & set(test_df["root_domain"]))
    full_overlap = sorted(set(train_df["full_domain"]) & set(test_df["full_domain"]))

    rows = [
        {"check": "duplicate_urls_full_dataset", "value": duplicate_url_count, "pass": int(duplicate_url_count == 0)},
        {"check": "root_domain_overlap_train_test", "value": len(root_overlap), "pass": int(len(root_overlap) == 0)},
        {"check": "full_domain_overlap_train_test", "value": len(full_overlap), "pass": int(len(full_overlap) == 0)},
    ]
    return pd.DataFrame(rows)


def _evaluate(model: Pipeline, X_train: pd.DataFrame, y_train: pd.Series, X_test: pd.DataFrame, y_test: pd.Series) -> dict:
    model.fit(X_train, y_train)
    pred = model.predict(X_test)
    proba = model.predict_proba(X_test)[:, 1]

    fpr, tpr, _ = roc_curve(y_test, proba)
    return {
        "accuracy": accuracy_score(y_test, pred),
        "precision": precision_score(y_test, pred, zero_division=0),
        "recall": recall_score(y_test, pred, zero_division=0),
        "f1": f1_score(y_test, pred, zero_division=0),
        "roc_auc": auc(fpr, tpr),
        "pred": pred,
        "proba": proba,
        "fpr": fpr,
        "tpr": tpr,
        "fitted": model,
    }


def _ablation_sets(all_features: list[str]) -> dict[str, list[str]]:
    """Feature subsets for ablation: all, minus WHOIS, minus SSL, lexical-only, host-only."""
    lexical = [c for c in all_features if c in LEXICAL_FEATURES]
    host = [c for c in all_features if c in HOST_FEATURES]
    ssl = [c for c in all_features if c in SSL_FEATURES]
    whois = [c for c in all_features if c in WHOIS_FEATURES]

    out = {
        "all_features": all_features,
        "no_whois": [c for c in all_features if c not in whois],
        "no_ssl": [c for c in all_features if c not in ssl],
        "lexical_only": lexical,
        "host_only": host,
    }
    return {k: v for k, v in out.items() if len(v) > 0}


def train_and_evaluate(config: Phase3Config) -> tuple[pd.DataFrame, dict]:
    df = pd.read_csv(config.features_csv)
    all_features = _candidate_feature_columns(df)
    df["observed_at"] = pd.to_datetime(df["observed_at"], errors="coerce", utc=True)

    train_idx, test_idx, cutoff_time = _time_group_split(df)
    train_df = df.loc[train_idx].copy()
    test_df = df.loc[test_idx].copy()

    leakage_report = _leakage_checks(train_df, test_df, df)

    if int(leakage_report.loc[leakage_report["check"] == "duplicate_urls_full_dataset", "pass"].iloc[0]) == 0:
        raise ValueError("Leakage check failed: duplicate URLs in full dataset")
    if int(leakage_report.loc[leakage_report["check"] == "root_domain_overlap_train_test", "pass"].iloc[0]) == 0:
        raise ValueError("Leakage check failed: root domains overlap between train and test")
    if int(leakage_report.loc[leakage_report["check"] == "full_domain_overlap_train_test", "pass"].iloc[0]) == 0:
        raise ValueError("Leakage check failed: full domains overlap between train and test")

    X_train = train_df[all_features]
    y_train = (train_df["label"] == "malicious").astype(int)
    X_test = test_df[all_features]
    y_test = (test_df["label"] == "malicious").astype(int)

    metrics_rows = []
    evaluated = {}
    for model_name in ["logistic_regression", "random_forest", "svm"]:
        result = _evaluate(_build_model(model_name), X_train, y_train, X_test, y_test)
        metrics_rows.append(
            {
                "model": model_name,
                "feature_set": "all_features",
                "accuracy": result["accuracy"],
                "precision": result["precision"],
                "recall": result["recall"],
                "f1": result["f1"],
                "roc_auc": result["roc_auc"],
            }
        )
        evaluated[model_name] = result

    metrics_df = pd.DataFrame(metrics_rows).sort_values(["roc_auc", "f1"], ascending=False).reset_index(drop=True)
    best_name = metrics_df.iloc[0]["model"]
    best = evaluated[best_name]

    ablation_rows = []
    for feature_set_name, subset in _ablation_sets(all_features).items():
        result = _evaluate(_build_model(best_name), X_train[subset], y_train, X_test[subset], y_test)
        ablation_rows.append(
            {
                "model": best_name,
                "feature_set": feature_set_name,
                "feature_count": len(subset),
                "accuracy": result["accuracy"],
                "precision": result["precision"],
                "recall": result["recall"],
                "f1": result["f1"],
                "roc_auc": result["roc_auc"],
            }
        )

    ablation_df = pd.DataFrame(ablation_rows).sort_values("feature_set").reset_index(drop=True)

    ensure_dirs(
        config.metrics_output_csv.parent,
        config.model_output_path.parent,
        config.confusion_matrix_png.parent,
        config.roc_curve_png.parent,
    )

    metrics_df.to_csv(config.metrics_output_csv, index=False)
    ablation_df.to_csv(config.ablation_output_csv, index=False)
    leakage_report.to_csv(config.leakage_report_csv, index=False)

    best_bundle = {
        "model_name": best_name,
        "pipeline": best["fitted"],
        "feature_columns": all_features,
    }
    joblib.dump(best_bundle, config.model_output_path)

    meta = {
        "best_model": best_name,
        "feature_columns": all_features,
        "rows_total": int(len(df)),
        "rows_train": int(len(train_df)),
        "rows_test": int(len(test_df)),
        "train_root_domains": int(train_df["root_domain"].nunique()),
        "test_root_domains": int(test_df["root_domain"].nunique()),
        "time_cutoff_utc": cutoff_time.isoformat(),
    }
    config.model_meta_output_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    cm = confusion_matrix(y_test, best["pred"])
    plt.figure(figsize=(5, 4))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", cbar=False)
    plt.title(f"Confusion Matrix ({best_name})")
    plt.xlabel("Predicted")
    plt.ylabel("Actual")
    plt.tight_layout()
    plt.savefig(config.confusion_matrix_png, dpi=150)
    plt.close()

    plt.figure(figsize=(6, 4))
    for model_name, result in evaluated.items():
        plt.plot(result["fpr"], result["tpr"], label=model_name)
    plt.plot([0, 1], [0, 1], linestyle="--", color="gray")
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("ROC Curve")
    plt.legend()
    plt.tight_layout()
    plt.savefig(config.roc_curve_png, dpi=150)
    plt.close()

    return metrics_df, meta
