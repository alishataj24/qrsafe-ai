.PHONY: help setup pipeline validate scan dashboard

VENV_DIR ?= .venv
PY := $(VENV_DIR)/bin/python

help:
	@echo "QR Safe"
	@echo ""
	@echo "Targets:"
	@echo "  make setup       Create venv + install deps"
	@echo "  make pipeline     Run phases 1-5"
	@echo "  make validate     Run dataset validator"
	@echo "  make scan QR=...  Scan a QR image"
	@echo "  make dashboard    Run Streamlit dashboard"
	@echo ""
	@echo "Examples:"
	@echo "  make setup"
	@echo "  make pipeline"
	@echo "  make scan QR=artifacts/qr_images/sample_00001.png"
	@echo "  make dashboard"

$(VENV_DIR):
	python3 -m venv $(VENV_DIR)

setup: $(VENV_DIR)
	$(PY) -m pip install --upgrade pip
	$(PY) -m pip install -r requirements.txt
	$(PY) -m pip install -e .

pipeline: setup
	$(PY) scripts/run_all.py

validate: setup
	$(PY) scripts/validate_dataset.py

scan: setup
	@if [ -z "$(QR)" ]; then echo "Please set QR=path/to/qr.png"; exit 2; fi
	$(PY) scripts/scan_qr.py --qr "$(QR)" --no-prompt

dashboard: setup
	$(PY) -m streamlit run scripts/dashboard.py

