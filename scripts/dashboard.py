"""QR Safe: Security dashboard for analyzing QR destination safety."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
from datetime import datetime

import pandas as pd
import streamlit as st
import qrcode
import socket
from io import BytesIO

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_PATH = PROJECT_ROOT / "src"
if str(SRC_PATH) not in sys.path:
    sys.path.insert(0, str(SRC_PATH))

BEST_MODEL_FILE = PROJECT_ROOT / "models" / "best_model.joblib"
HISTORY_FILE = PROJECT_ROOT / "scan_history.json"

def get_local_ip():
    """Detect current local IP address for sharing."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

# Default to current IP if not overridden
DETECTED_IP = get_local_ip()
DEFAULT_NETWORK_URL = f"http://{DETECTED_IP}:8501"

_PREMIUM_CSS = """
<style>
:root {
  --bg: #0f1419;
  --card: #1a2332;
  --accent: #3d8bfd;
  --text: #e8eef7;
  --muted: #8b9cb3;
  --border: #2d3a4d;
}
.block-container { padding-top: 2rem; max-width: 850px; }
.hero {
  background: linear-gradient(135deg, #1a2332 0%, #0d1624 50%, #152238 100%);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 2rem;
  margin-bottom: 2rem;
  text-align: center;
  box-shadow: 0 8px 32px rgba(0,0,0,0.35);
}
.hero h1 { color: var(--text); font-weight: 700; margin: 0; }
.hero p { color: var(--muted); margin-top: 0.5rem; font-size: 1.1rem; }

.history-item {
    background: #1e293b;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.6rem 0.8rem;
    margin-bottom: 0.6rem;
    font-size: 0.85rem;
}
.share-box {
    background: #0f172a;
    border: 1px dashed var(--border);
    border-radius: 12px;
    padding: 1rem;
    text-align: center;
    margin-bottom: 1.5rem;
}
</style>
"""

_CARD_BASE = "border-radius: 12px; padding: 2.5rem; text-align: center; margin-top: 1rem;"
_STYLE_MALICIOUS = f"background: #450a0a; border: 1px solid #f87171; color: #fecaca; {_CARD_BASE}"
_STYLE_SUSPICIOUS = f"background: #451a03; border: 1px solid #fbbf24; color: #fef3c7; {_CARD_BASE}"
_STYLE_BENIGN = f"background: #064e3b; border: 1px solid #34d399; color: #d1fae5; {_CARD_BASE}"
_STYLE_INFO = f"background: #1e3a8a; border: 1px solid #3d8bfd; color: #dbeafe; {_CARD_BASE}"

st.set_page_config(page_title="QR Safe", layout="centered", initial_sidebar_state="expanded")
st.markdown(_PREMIUM_CSS, unsafe_allow_html=True)

# Persistence Helpers
def load_history() -> list:
    if HISTORY_FILE.exists():
        try:
            with open(HISTORY_FILE, "r") as f:
                return json.load(f)
        except Exception:
            return []
    return []

def save_history(history: list):
    try:
        with open(HISTORY_FILE, "w") as f:
            json.dump(history, f)
    except Exception:
        pass

# Initialize Session State
if "history" not in st.session_state:
    st.session_state.history = load_history()

# --- SIDEBAR (Sharing & History Feed) ---
with st.sidebar:
    st.markdown("<h1>🚀 Share App</h1>", unsafe_allow_html=True)
    
    # DYNAMIC SHARING: Logic for QR generation
    # 1. Start with the local network IP as the foundation
    display_url = DEFAULT_NETWORK_URL
    
    # 2. Automatically detect if we are being accessed via a Public Tunnel
    try:
        headers = st.context.headers
        if headers and "Host" in headers:
            current_host = headers["Host"]
            
            # Use detected host only if it's NOT localhost/127.0.0.1
            if "localhost" not in current_host and "127.0.0.1" not in current_host:
                # If host starts with a number (like 192.168...), use http. Otherwise, use https (for tunnels).
                is_ip = any(char.isdigit() for char in current_host.split(':')[0])
                protocol = "http" if is_ip else "https"
                
                if current_host.startswith("http"):
                    display_url = current_host
                else:
                    display_url = f"{protocol}://{current_host}"
    except Exception:
        pass

    st.markdown("<p style='color: #8b9cb3; font-size: 0.9rem;'>Scan to join this live demo:</p>", unsafe_allow_html=True)
    
    # Generate Share QR
    qr = qrcode.QRCode(version=1, box_size=10, border=1)
    qr.add_data(display_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="white", back_color="#0f1419")
    
    buf = BytesIO()
    img.save(buf, format="PNG")
    st.image(buf.getvalue(), caption="Join the Live Feed", width="stretch")
    st.code(display_url, language="text")

    st.write("---")

    st.subheader("📜 Live Community Feed")
    if not st.session_state.history:
        st.info("No scans yet. Be the first!")
    else:
        for item in st.session_state.history:
            url_short = (item["url"][:25] + "..") if len(item["url"]) > 25 else item["url"]
            st.markdown(
                f"<div class='history-item'>"
                f"<div style='display: flex; justify-content: space-between; align-items: center;'>"
                f"<span><b>{item['icon']} {item['label']}</b></span>"
                f"<span style='color:#8b9cb3; font-size: 0.75rem;'>{item['time']}</span>"
                f"</div>"
                f"<div style='margin-top: 4px; overflow: hidden; text-overflow: ellipsis;'><code>{url_short}</code></div>"
                f"</div>",
                unsafe_allow_html=True
            )
        
        if st.button("🗑️ Reset Community Feed", width="stretch"):
            st.session_state.history = []
            if HISTORY_FILE.exists():
                HISTORY_FILE.unlink()
            st.rerun()

# --- MAIN PAGE (Hero & Scanner) ---
st.markdown(
    '<div class="hero"><h1>QR Safe</h1>'
    "<p>Machine Learning Based QR Security Pipeline — Community Demo</p></div>",
    unsafe_allow_html=True,
)

# Centered Scanner
mode = st.radio("Scanner Mode", ["📤 Upload Image", "📸 Live Camera"], horizontal=True, label_visibility="collapsed")

uploaded = None
if mode == "📤 Upload Image":
    uploaded = st.file_uploader("Upload QR image", type=["png", "jpg", "jpeg", "bmp", "webp"], label_visibility="collapsed")
else:
    uploaded = st.camera_input("Scan QR with Camera", label_visibility="collapsed")

if uploaded and BEST_MODEL_FILE.exists():
    from qrsafe.decision_engine import QRDecisionEngine
    from qrsafe.features import get_registered_domain

    suffix = Path(uploaded.name).suffix or ".png"
    temp_path = Path(tempfile.gettempdir()) / f"qrsafe_final_{abs(hash(uploaded.name))}{suffix}"
    
    try:
        temp_path.write_bytes(uploaded.getvalue())
        engine = QRDecisionEngine(BEST_MODEL_FILE, trust_policy_enabled=True)
        result = engine.scan_qr(temp_path)

        if result.risk_label == "decode_failed":
            st.error("Could not read any QR code from this image.")
            st.info("💡 **Demo Tip**: Try bringing the QR code closer or tilt the screen to avoid glare!")
        else:
            # Display Decoded Info (Unmasking Logic)
            if result.original_url and result.original_url != result.decoded_url:
                st.markdown(f"**Short Link Detected:** `{result.original_url}`")
                st.markdown(f"<p style='color: #fbbf24; font-weight: 600;'>🔍 UNMASKED DESTINATION: <code>{result.decoded_url}</code></p>", unsafe_allow_html=True)
            else:
                st.markdown(f"**Decoded URL:** `{result.decoded_url}`")

            # Main Result Card
            status_icon = "✅"
            if result.risk_label == "malicious":
                st.markdown(f"<div style='{_STYLE_MALICIOUS}'><h2>❌ UNSAFE / MALICIOUS</h2><p>Phishing or high-risk link detected. Do not open.</p></div>", unsafe_allow_html=True)
                status_icon = "❌"
            elif result.risk_label == "suspicious":
                st.markdown(f"<div style='{_STYLE_SUSPICIOUS}'><h2>⚠️ CAUTION / SUSPICIOUS</h2><p>Elevated risk indicators detected. Use caution.</p></div>", unsafe_allow_html=True)
                status_icon = "⚠️"
            elif result.risk_label == "informational":
                st.markdown(f"<div style='{_STYLE_INFO}'><h2>ℹ️ INFORMATIONAL</h2><p>Phone number or contact info detected.</p></div>", unsafe_allow_html=True)
                status_icon = "ℹ️"
            else:
                st.markdown(f"<div style='{_STYLE_BENIGN}'><h2>✅ SAFE TO OPEN</h2><p>This URL appears legitimate and low-risk based on model analysis.</p></div>", unsafe_allow_html=True)

            if result.trust_adjusted:
                st.markdown(
                    "<div style='background: #064e3b; border: 1px solid #34d399; border-radius: 8px; padding: 0.75rem; text-align: center; margin-top: 1rem;'>"
                    f"<span style='color: #34d399; font-weight: 700;'>🛡️ VERIFIED OFFICIAL SOURCE: {get_registered_domain(result.decoded_url)}</span>"
                    "</div>",
                    unsafe_allow_html=True,
                )

            # Safety Habit Checklist (Non-technical)
            with st.container():
                st.write("")
                st.markdown("<p style='color: #8b9cb3; font-size: 0.9rem; margin-bottom: 0.5rem;'>🛡️ PROTECT YOURSELF:</p>", unsafe_allow_html=True)
                col1, col2 = st.columns(2)
                with col1:
                    st.markdown("<li style='font-size: 0.8rem; color: #8b9cb3;'>Check for spelling errors in the domain.</li>", unsafe_allow_html=True)
                with col2:
                    st.markdown("<li style='font-size: 0.8rem; color: #8b9cb3;'>Never enter passwords on unknown sites.</li>", unsafe_allow_html=True)

            if result.risk_label != "informational":
                st.write("")
                st.link_button("Open URL in browser", result.decoded_url, type="primary", width="stretch")

            # Update History (with Persistence)
            label_map = {"malicious": "MALICIOUS", "suspicious": "SUSPICIOUS", "informational": "INFO", "benign": "SAFE"}
            entry = {
                "time": datetime.now().strftime("%H:%M:%S"),
                "url": result.decoded_url,
                "icon": status_icon,
                "label": label_map.get(result.risk_label, "SAFE")
            }
            if not st.session_state.history or st.session_state.history[0]["time"] != entry["time"]:
                st.session_state.history.insert(0, entry)
                st.session_state.history = st.session_state.history[:8]
                save_history(st.session_state.history)

    finally:
        temp_path.unlink(missing_ok=True)

elif uploaded and not BEST_MODEL_FILE.exists():
    st.error("System Error: Model file missing.")
