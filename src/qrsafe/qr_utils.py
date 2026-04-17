"""QR image generation and decoding utilities."""

from pathlib import Path

import qrcode
from PIL import Image

_PYZBAR_AVAILABLE = False
try:
    from pyzbar.pyzbar import decode as _pyzbar_decode

    _PYZBAR_AVAILABLE = True
except Exception:
    _pyzbar_decode = None


def generate_qr(url: str, output_path: Path, box_size: int = 8, border: int = 2) -> None:
    """Generate a QR PNG for a URL."""
    qr = qrcode.QRCode(version=None, box_size=box_size, border=border)
    qr.add_data(url)
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(output_path)


def decode_qr(image_path: Path) -> str:
    """Decode the first QR payload from an image."""
    # Primary path: pyzbar (requires zbar shared library on macOS/Linux)
    if _PYZBAR_AVAILABLE and _pyzbar_decode is not None:
        with Image.open(image_path) as img:
            decoded = _pyzbar_decode(img)
        if not decoded:
            raise ValueError(f"No QR code detected in {image_path}")
        return decoded[0].data.decode("utf-8")

    # Fallback: OpenCV QRCodeDetector (no zbar dependency)
    try:
        import cv2  # type: ignore
    except Exception as exc:
        raise ImportError(
            "QR decoding backend unavailable. Install zbar for pyzbar (recommended), "
            "or install opencv-python for the built-in fallback."
        ) from exc

    img_bgr = cv2.imread(str(image_path))
    if img_bgr is None:
        raise ValueError(f"Could not read image: {image_path}")

    detector = cv2.QRCodeDetector()

    # Create multiple "clean" versions of the image to help the detector
    gray = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
    
    # 1. Standard approach with scaling
    for scale in (1.0, 1.5, 2.0):
        target = gray if scale == 1.0 else cv2.resize(gray, (0, 0), fx=scale, fy=scale, interpolation=cv2.INTER_LINEAR)
        data, points, _ = detector.detectAndDecode(target)
        if data:
            return data

    # 2. Adaptive Thresholding (Excellent for removing glare from screens)
    # This creates a high-contrast black/white image even with lighting gradients.
    thresh = cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 11, 2)
    data, points, _ = detector.detectAndDecode(thresh)
    if data:
        return data

    # 3. Denoising + Thresholding (Good for low-light noise)
    blurred = cv2.GaussianBlur(gray, (5, 5), 0)
    _, simple_thresh = cv2.threshold(blurred, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    data, points, _ = detector.detectAndDecode(simple_thresh)
    if data:
        return data

    raise ValueError(f"No QR code detected in {image_path}")
