#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

VENV_DIR="${VENV_DIR:-.venv}"

usage() {
  cat <<'EOF'
QR Safe runner

Usage:
  ./run.sh setup
  ./run.sh pipeline
  ./run.sh validate
  ./run.sh scan <path/to/qr.png>
  ./run.sh dashboard

Environment:
  VENV_DIR   Virtualenv directory (default: .venv)
  SCAN_OPEN  If set to 1, open URL after scan (default: 0)
  SCAN_PROMPT If set to 1, ask before opening (default: 0; non-interactive)

Examples:
  ./run.sh setup
  ./run.sh pipeline
  ./run.sh scan artifacts/qr_images/sample_00001.png
  ./run.sh dashboard
EOF
}

ensure_venv() {
  if [[ ! -d "$VENV_DIR" ]]; then
    python3 -m venv "$VENV_DIR"
  fi

  # shellcheck disable=SC1090
  source "$VENV_DIR/bin/activate"
}

cmd="${1:-}"
case "$cmd" in
  setup)
    ensure_venv
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt
    python -m pip install -e .
    ;;

  pipeline)
    ensure_venv
    python scripts/run_all.py
    ;;

  validate)
    ensure_venv
    python scripts/validate_dataset.py
    ;;

  scan)
    shift || true
    qr="${1:-}"
    if [[ -z "$qr" ]]; then
      echo "Missing QR path." >&2
      usage
      exit 2
    fi
    ensure_venv
    # Non-interactive by default so the runner doesn't hang in demos/CI.
    if [[ "${SCAN_OPEN:-0}" == "1" ]]; then
      if [[ "${SCAN_PROMPT:-0}" == "1" ]]; then
        python scripts/scan_qr.py --qr "$qr"
      else
        python scripts/scan_qr.py --qr "$qr" --open --no-prompt
      fi
    else
      python scripts/scan_qr.py --qr "$qr" --no-prompt
    fi
    ;;

  dashboard)
    ensure_venv
    python -m streamlit run scripts/dashboard.py
    ;;

  ""|-h|--help|help)
    usage
    ;;

  *)
    echo "Unknown command: $cmd" >&2
    usage
    exit 2
    ;;
esac

