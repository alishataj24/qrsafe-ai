"""CLI entrypoint for Phase 3 model training."""

from _bootstrap import bootstrap


def main() -> None:
    bootstrap()

    from qrsafe.config import (
        BEST_MODEL_FILE,
        BEST_MODEL_META_FILE,
        PHASE2_FEATURES_CSV,
        PHASE3_ABLATION_CSV,
        PHASE3_CONFUSION_MATRIX_PNG,
        PHASE3_LEAKAGE_REPORT_CSV,
        PHASE3_METRICS_CSV,
        PHASE3_ROC_PNG,
    )
    from qrsafe.modeling import Phase3Config, train_and_evaluate

    metrics, meta = train_and_evaluate(
        Phase3Config(
            features_csv=PHASE2_FEATURES_CSV,
            model_output_path=BEST_MODEL_FILE,
            model_meta_output_path=BEST_MODEL_META_FILE,
            metrics_output_csv=PHASE3_METRICS_CSV,
            ablation_output_csv=PHASE3_ABLATION_CSV,
            leakage_report_csv=PHASE3_LEAKAGE_REPORT_CSV,
            confusion_matrix_png=PHASE3_CONFUSION_MATRIX_PNG,
            roc_curve_png=PHASE3_ROC_PNG,
        )
    )

    print("Phase 3 complete")
    print(metrics.to_string(index=False))
    print(f"Best model: {meta['best_model']}")
    print(f"Time cutoff (UTC): {meta['time_cutoff_utc']}")
    print(f"Saved model: {BEST_MODEL_FILE}")
    print(f"Ablation CSV: {PHASE3_ABLATION_CSV}")
    print(f"Leakage report CSV: {PHASE3_LEAKAGE_REPORT_CSV}")


if __name__ == "__main__":
    main()
