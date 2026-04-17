"""CLI entrypoint for Phase 1 dataset generation."""

from pathlib import Path
import sys


def main() -> None:
    project_root = Path(__file__).resolve().parents[1]
    src_path = project_root / "src"
    if str(src_path) not in sys.path:
        sys.path.insert(0, str(src_path))

    from qrsafe.config import RAW_URL_DATASET_CSV
    from qrsafe.phase1 import Phase1Config, build_phase1_dataset

    # Keep Phase 1 deterministic across re-runs.
    qr_dir = project_root / "artifacts" / "qr_images"
    if qr_dir.exists():
        for old in qr_dir.glob("*.png"):
            try:
                old.unlink()
            except Exception:
                pass

    config = Phase1Config(
        benign_urls_path=project_root / "data" / "raw" / "benign_urls.txt",
        malicious_urls_path=project_root / "data" / "raw" / "malicious_urls.txt",
        qr_output_dir=qr_dir,
        output_csv=project_root / "data" / "processed" / "phase1_qr_dataset.csv",
        summary_path=project_root / "data" / "processed" / "phase1_summary.txt",
        raw_dataset_csv=RAW_URL_DATASET_CSV,
    )

    df = build_phase1_dataset(config)

    print("Phase 1 complete")
    print(f"Total rows: {len(df)}")
    print(f"Decode success: {int(df['decode_ok'].sum())}/{len(df)}")
    print(f"Roundtrip success: {int(df['roundtrip_ok'].sum())}/{len(df)}")
    print(f"Unique root domains: {df['root_domain'].nunique()}")
    print(f"Output CSV: {config.output_csv}")


if __name__ == "__main__":
    main()
