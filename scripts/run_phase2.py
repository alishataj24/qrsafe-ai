"""CLI entrypoint for Phase 2 feature extraction."""

from _bootstrap import bootstrap


def main() -> None:
    bootstrap()

    from qrsafe.config import PHASE1_DATASET_CSV, PHASE2_FEATURES_CSV
    from qrsafe.features import Phase2Config, build_feature_dataset

    df = build_feature_dataset(
        Phase2Config(
            phase1_dataset_csv=PHASE1_DATASET_CSV,
            output_features_csv=PHASE2_FEATURES_CSV,
        )
    )

    print("Phase 2 complete")
    print(f"Rows: {len(df)}")
    print(f"Columns: {len(df.columns)}")
    print(f"Output CSV: {PHASE2_FEATURES_CSV}")


if __name__ == "__main__":
    main()

