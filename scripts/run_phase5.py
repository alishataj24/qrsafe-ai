"""CLI entrypoint for Phase 5 authenticity testing."""

from _bootstrap import bootstrap


def main() -> None:
    bootstrap()

    from qrsafe.authenticity import AuthenticityConfig, run_authenticity_test
    from qrsafe.config import PHASE1_DATASET_CSV, PHASE5_AUTH_REPORT_CSV, REPORTS_DIR

    tampered_dir = REPORTS_DIR / "tampered_qr"
    out = run_authenticity_test(
        AuthenticityConfig(
            phase1_dataset_csv=PHASE1_DATASET_CSV,
            output_report_csv=PHASE5_AUTH_REPORT_CSV,
            tampered_dir=tampered_dir,
        )
    )

    tampered_detect_rate = out["tampered_detected"].mean()

    print("Phase 5 complete")
    print(f"Samples tested: {len(out)}")
    print(f"Tampered detection rate: {tampered_detect_rate:.2%}")
    print(f"Output: {PHASE5_AUTH_REPORT_CSV}")


if __name__ == "__main__":
    main()

