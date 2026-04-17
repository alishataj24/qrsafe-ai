"""Generate a larger balanced URL dataset for experiments."""

from __future__ import annotations

import argparse
import random
from pathlib import Path

BENIGN_DOMAINS = [
    "wikipedia.org",
    "nasa.gov",
    "github.com",
    "mit.edu",
    "harvard.edu",
    "stanford.edu",
    "nytimes.com",
    "bbc.com",
    "khanacademy.org",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "cdc.gov",
    "who.int",
    "unicef.org",
    "mozilla.org",
    "python.org",
    "cloudflare.com",
    "openstreetmap.org",
    "britannica.com",
]

BENIGN_PATHS = [
    "",
    "/about",
    "/news",
    "/help",
    "/contact",
    "/careers",
    "/research",
    "/blog",
    "/docs",
    "/privacy",
]

MALICIOUS_BRANDS = [
    "paypal",
    "google",
    "apple",
    "microsoft",
    "instagram",
    "facebook",
    "bank",
    "binance",
    "coinbase",
    "amazon",
]

MALICIOUS_TOKENS = [
    "secure",
    "verify",
    "account",
    "update",
    "billing",
    "urgent",
    "bonus",
    "reward",
    "wallet",
    "seed",
    "recovery",
    "support",
    "login",
    "claim",
]

MALICIOUS_TLDS = ["com", "net", "org", "info", "biz", "site", "online"]


def _generate_benign(n: int, rng: random.Random) -> list[str]:
    urls: set[str] = set()
    while len(urls) < n:
        domain = rng.choice(BENIGN_DOMAINS)
        scheme = "https" if rng.random() < 0.95 else "http"
        path = rng.choice(BENIGN_PATHS)
        if rng.random() < 0.3:
            path = f"{path}/" + rng.choice(["index", "article", "item", "page", "guide"])
        if rng.random() < 0.25:
            qk = rng.choice(["id", "lang", "ref", "topic", "q"])
            qv = rng.choice(["en", "us", "2026", "security", "overview", "101", "42"])
            url = f"{scheme}://www.{domain}{path}?{qk}={qv}"
        else:
            url = f"{scheme}://www.{domain}{path}"
        urls.add(url.rstrip("/"))
    return sorted(urls)


def _generate_malicious(n: int, rng: random.Random) -> list[str]:
    urls: set[str] = set()
    while len(urls) < n:
        brand = rng.choice(MALICIOUS_BRANDS)
        toks = rng.sample(MALICIOUS_TOKENS, k=3)
        domain = f"{brand}-{toks[0]}-{toks[1]}-{toks[2]}.{rng.choice(MALICIOUS_TLDS)}"
        scheme = "http" if rng.random() < 0.9 else "https"
        path = rng.choice([
            "/login",
            "/verify",
            "/confirm",
            "/update",
            "/reset",
            "/claim",
            "/security-check",
        ])
        params = [
            f"session={rng.randint(100000,999999)}",
            f"token={rng.randint(10000,99999)}",
        ]
        if rng.random() < 0.5:
            params.append(f"redirect={rng.choice(['wallet','billing','account'])}")
        query = "&".join(params)
        urls.add(f"{scheme}://{domain}{path}?{query}")
    return sorted(urls)


def write_lines(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate larger benign/malicious URL text files")
    parser.add_argument("--benign", type=int, default=500)
    parser.add_argument("--malicious", type=int, default=500)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out-dir", type=Path, default=Path("data/raw"))
    args = parser.parse_args()

    rng = random.Random(args.seed)
    benign = _generate_benign(args.benign, rng)
    malicious = _generate_malicious(args.malicious, rng)

    benign_path = args.out_dir / "benign_urls.txt"
    malicious_path = args.out_dir / "malicious_urls.txt"
    write_lines(benign_path, benign)
    write_lines(malicious_path, malicious)

    print(f"Generated benign URLs: {len(benign)} -> {benign_path}")
    print(f"Generated malicious URLs: {len(malicious)} -> {malicious_path}")


if __name__ == "__main__":
    main()
