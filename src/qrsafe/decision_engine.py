"""Runtime decision engine: risk score, label, and feature explanations before the user opens a URL."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import joblib
import pandas as pd

from qrsafe.features import extract_host_features, extract_lexical_features, runtime_whois_defaults
from qrsafe.qr_utils import decode_qr
from qrsafe.trust import apply_trust_policy


@dataclass
class DecisionThresholds:
    benign_max: float = 0.35
    suspicious_max: float = 0.70


@dataclass
class ScanResult:
    qr_path: str
    decoded_url: str
    malicious_probability: float
    risk_label: str
    top_features: list[tuple[str, float]]
    error: str = ""
    raw_malicious_probability: float = float("nan")
    trust_adjusted: bool = False
    trust_note: str = ""
    original_url: str = ""


class QRDecisionEngine:
    def __init__(
        self,
        model_path: Path,
        thresholds: DecisionThresholds | None = None,
        *,
        trust_policy_enabled: bool = True,
    ) -> None:
        bundle = joblib.load(model_path)
        self.model_name = bundle["model_name"]
        self.pipeline = bundle["pipeline"]
        self.feature_columns = bundle["feature_columns"]
        self.thresholds = thresholds or DecisionThresholds()
        self.trust_policy_enabled = trust_policy_enabled

    def _feature_row(self, url: str) -> pd.DataFrame:
        feats: dict[str, float | int] = {}
        feats.update(extract_lexical_features(url))
        feats.update(extract_host_features(url))
        feats.update(runtime_whois_defaults())
        row = {k: feats.get(k, 0) for k in self.feature_columns}
        return pd.DataFrame([row])

    def _risk_label(self, p_malicious: float) -> str:
        if p_malicious <= self.thresholds.benign_max:
            return "benign"
        if p_malicious <= self.thresholds.suspicious_max:
            return "suspicious"
        return "malicious"

    def _top_features(self, features_df: pd.DataFrame) -> list[tuple[str, float]]:
        vector = features_df.iloc[0].to_dict()
        clf = self.pipeline.named_steps["clf"]

        if hasattr(clf, "feature_importances_"):
            importances = clf.feature_importances_
            scored = []
            for idx, name in enumerate(self.feature_columns):
                scored.append((name, float(importances[idx] * float(vector[name]))))
            scored.sort(key=lambda x: abs(x[1]), reverse=True)
            return scored[:5]

        if hasattr(clf, "coef_"):
            coefs = clf.coef_[0]
            scored = []
            for idx, name in enumerate(self.feature_columns):
                scored.append((name, float(coefs[idx] * float(vector[name]))))
            scored.sort(key=lambda x: abs(x[1]), reverse=True)
            return scored[:5]

        top_by_value = sorted(vector.items(), key=lambda x: abs(float(x[1])), reverse=True)[:5]
        return [(k, float(v)) for k, v in top_by_value]

    def scan_qr(self, qr_path: Path) -> ScanResult:
        try:
            decoded_url = decode_qr(qr_path)
        except Exception as exc:
            return ScanResult(
                qr_path=str(qr_path),
                decoded_url="",
                malicious_probability=float("nan"),
                risk_label="decode_failed",
                top_features=[],
                error=str(exc),
                raw_malicious_probability=float("nan"),
                original_url="",
            )

        if not decoded_url.lower().startswith(("http://", "https://")):
            return ScanResult(
                qr_path=str(qr_path),
                decoded_url=decoded_url,
                malicious_probability=0.0,
                risk_label="informational",
                top_features=[],
                raw_malicious_probability=0.0,
                original_url=decoded_url,
            )

        # REDIRECT UNMASKING: Follow the link to see the final destination
        import requests
        final_url = decoded_url
        try:
            with requests.get(decoded_url, stream=True, allow_redirects=True, timeout=3.0) as r:
                final_url = r.url
        except Exception:
            # If site is down or timeout, we proceed with the original decoded URL
            pass

        # Use the FINAL URL for analysis (more accurate for bit.ly/shorteners)
        features_df = self._feature_row(final_url)
        p_raw = float(self.pipeline.predict_proba(features_df)[0][1])

        p_final = p_raw
        trust_adjusted = False
        trust_note = ""
        if self.trust_policy_enabled:
            p_final, trust_adjusted, trust_note = apply_trust_policy(final_url, p_raw)

        risk = self._risk_label(p_final)
        top = self._top_features(features_df)

        return ScanResult(
            qr_path=str(qr_path),
            decoded_url=final_url, # Show the UNMASKED URL
            malicious_probability=p_final,
            risk_label=risk,
            top_features=top,
            raw_malicious_probability=p_raw,
            trust_adjusted=trust_adjusted,
            trust_note=trust_note,
            original_url=decoded_url,
        )
