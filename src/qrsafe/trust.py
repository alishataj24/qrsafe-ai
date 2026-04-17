"""Known-good registered-domain policy to reduce absurd false positives on major HTTPS sites.

The ML model is trained on synthetic / mixed data and can misfire on household brands.
This layer is conservative: only widely recognized registrable domains over HTTPS.
"""

from __future__ import annotations

from urllib.parse import urlparse

from qrsafe.features import get_registered_domain

# Registrable domains (eTLD+1 style), lowercase. Keep this list tight — no URL shorteners.
TRUSTED_REGISTERED_DOMAINS: frozenset[str] = frozenset(
    {
        "google.com",
        "youtube.com",
        "youtu.be",
        "gstatic.com",
        "microsoft.com",
        "live.com",
        "office.com",
        "apple.com",
        "icloud.com",
        "amazon.com",
        "amazon.co.uk",
        "github.com",
        "wikipedia.org",
        "reddit.com",
        "twitter.com",
        "x.com",
        "linkedin.com",
        "instagram.com",
        "facebook.com",
        "meta.com",
        "whatsapp.com",
        "netflix.com",
        "spotify.com",
        "adobe.com",
        "mozilla.org",
        "openai.com",
        "bbc.com",
        "bbc.co.uk",
        "yahoo.com",
        "bing.com",
        "msn.com",
        "ibm.com",
        "oracle.com",
        "salesforce.com",
        "dropbox.com",
        "zoom.us",
        "slack.com",
        "paypal.com",
        "stripe.com",
        "ebay.com",
        "wikimedia.org",
        "archive.org",
        "ubuntu.com",
        "debian.org",
        "pypi.org",
        "npmjs.com",
        "cloudflare.com",
        "nvidia.com",
        "intel.com",
        "scan.page",
        "canva.com",
        "canvaqr.com",
        "reskilll.com",
        "reskill.com",
    }
)

# Cap model score for trusted HTTPS targets so labels stay in the benign band (see DecisionThresholds).
TRUSTED_PROBABILITY_CAP = 0.18


def apply_trust_policy(url: str, model_malicious_proba: float) -> tuple[float, bool, str]:
    """Return (adjusted_probability, was_adjusted, user_visible_note)."""
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        return model_malicious_proba, False, ""

    reg = get_registered_domain(url)
    if not reg or reg not in TRUSTED_REGISTERED_DOMAINS:
        return model_malicious_proba, False, ""

    capped = min(float(model_malicious_proba), TRUSTED_PROBABILITY_CAP)
    if capped < model_malicious_proba:
        return (
            capped,
            True,
            f"Score dampened for known HTTPS host `{reg}` (model raw {model_malicious_proba:.2%}).",
        )
    return capped, False, ""
