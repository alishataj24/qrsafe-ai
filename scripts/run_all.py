"""Run all QR Safe phases end-to-end."""

import subprocess
from pathlib import Path
import sys


SCRIPTS = [
    "run_phase1.py",
    "run_phase2.py",
    "run_phase3.py",
    "run_phase4.py",
    "run_phase5.py",
]


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    python = sys.executable

    for script in SCRIPTS:
        script_path = root / "scripts" / script
        print(f"\n=== Running {script} ===")
        subprocess.run([python, str(script_path)], check=True)

    print("\nAll phases completed.")


if __name__ == "__main__":
    main()
