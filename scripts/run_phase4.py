"""CLI entrypoint for Phase 4 decision engine scanning."""

from _bootstrap import bootstrap


def main() -> None:
    bootstrap()

    from qrsafe.config import ARTIFACTS_DIR, BEST_MODEL_FILE, QR_DIR
    from qrsafe.phase4 import Phase4Config, run_phase4_scan

    output_csv = ARTIFACTS_DIR / "reports" / "phase4_scan_results.csv"
    out = run_phase4_scan(
        Phase4Config(
            model_path=BEST_MODEL_FILE,
            qr_dir=QR_DIR,
            output_csv=output_csv,
        )
    )

    print("Phase 4 complete")
    print(f"Scanned QR files: {len(out)}")
    print(f"Output: {output_csv}")


if __name__ == "__main__":
    main()

