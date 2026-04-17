"""QR Safe CLI: decode QR, ML risk score + explanation, optional open only after user consent."""

from __future__ import annotations

import argparse
import math
import sys
import webbrowser
from pathlib import Path


def _bootstrap() -> Path:
    project_root = Path(__file__).resolve().parents[1]
    src_path = project_root / "src"
    if str(src_path) not in sys.path:
        sys.path.insert(0, str(src_path))
    return project_root


def _ask_yes_no(prompt: str) -> bool:
    answer = input(prompt).strip().lower()
    return answer in {"y", "yes"}


def main() -> None:
    _bootstrap()

    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    from qrsafe.config import BEST_MODEL_FILE
    from qrsafe.decision_engine import QRDecisionEngine

    console = Console()

    parser = argparse.ArgumentParser(description="Scan a QR image and classify URL safety before opening")
    parser.add_argument("--qr", type=Path, required=True, help="Path to QR image (png/jpg)")
    parser.add_argument("--open", action="store_true", help="Open URL automatically after scan")
    parser.add_argument("--no-prompt", action="store_true", help="Skip open confirmation prompt")
    parser.add_argument(
        "--no-trust",
        action="store_true",
        help="Disable known-HTTPS damping (raw model scores only; for research)",
    )
    args = parser.parse_args()

    if not BEST_MODEL_FILE.exists():
        console.print(f"[red]Model not found:[/red] {BEST_MODEL_FILE}\nRun [bold]scripts/run_phase3.py[/bold] first.")
        raise SystemExit(1)
    if not args.qr.exists():
        console.print(f"[red]QR image not found:[/red] {args.qr}")
        raise SystemExit(1)

    engine = QRDecisionEngine(BEST_MODEL_FILE, trust_policy_enabled=not args.no_trust)
    result = engine.scan_qr(args.qr)

    if result.risk_label == "decode_failed":
        console.print(Panel.fit(
            "[red bold]Decode failed[/red bold]\n" + (result.error or "No QR payload."),
            title="QR Safe",
            border_style="red",
        ))
        return

    risk_style = {"benign": "green", "suspicious": "yellow", "malicious": "red"}[result.risk_label]

    lines = [
        f"[dim]URL[/dim]  {result.decoded_url}",
        f"[dim]Risk[/dim] [{risk_style}]{result.risk_label.upper()}[/{risk_style}]",
        f"[dim]Score[/dim] {result.malicious_probability:.2%} effective",
    ]
    if result.trust_adjusted and not math.isnan(result.raw_malicious_probability):
        lines.append(f"[dim]Raw model[/dim] {result.raw_malicious_probability:.2%}")

    console.print(Panel.fit("\n".join(lines), title="[bold]QR Safe[/bold]", border_style="blue", box=box.ROUNDED))

    if result.trust_note:
        console.print(f"[cyan]{result.trust_note}[/cyan]")

    table = Table(title="Top signals", box=box.SIMPLE_HEAD, show_header=True, header_style="bold")
    table.add_column("Feature")
    table.add_column("Weight × value", justify="right")
    for name, value in result.top_features:
        pretty = name.replace("_", " ").title()
        table.add_row(pretty, f"{value:.4f}")
    console.print(table)

    if result.risk_label == "malicious":
        console.print("[red bold]Do not open[/red bold] unless you are certain this QR is legitimate.")
    elif result.risk_label == "suspicious":
        console.print("[yellow]Verify manually[/yellow] before opening.")
    else:
        console.print("[green]Lower risk[/green] — still confirm the context.")

    should_open = False
    if args.open:
        should_open = True
    elif not args.no_prompt:
        should_open = _ask_yes_no("Open this URL in your browser? [y/N]: ")

    if should_open:
        webbrowser.open(result.decoded_url)
        console.print("[dim]Browser launched.[/dim]")
    else:
        console.print("[dim]URL not opened.[/dim]")


if __name__ == "__main__":
    main()
