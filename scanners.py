from __future__ import annotations

import io
import re
import time
import cv2
import numpy as np
from PIL import Image

try:
    from pyzbar.pyzbar import decode as pyzbar_decode  # type: ignore
except Exception:
    pyzbar_decode = None

MAX_DECODE_SECONDS = 6.0


def _pil_to_bgr(pil_img: Image.Image) -> np.ndarray:
    if pil_img.mode in ("RGBA", "LA") or ("transparency" in pil_img.info):
        rgba = pil_img.convert("RGBA")
        bg = Image.new("RGB", rgba.size, (255, 255, 255))
        bg.paste(rgba, mask=rgba.split()[3])
        rgb = bg
    else:
        rgb = pil_img.convert("RGB")
    return cv2.cvtColor(np.array(rgb), cv2.COLOR_RGB2BGR)


def _add_border(img: np.ndarray, pad: int) -> np.ndarray:
    if pad <= 0:
        return img
    val = 255 if img.ndim == 2 else (255, 255, 255)
    return cv2.copyMakeBorder(img, pad, pad, pad, pad, cv2.BORDER_CONSTANT, value=val)


def _resize_scale(img: np.ndarray, scale: float) -> np.ndarray:
    if scale == 1.0:
        return img
    interp = cv2.INTER_CUBIC if scale > 1.0 else cv2.INTER_AREA
    return cv2.resize(img, None, fx=scale, fy=scale, interpolation=interp)


def _rotate_image(img: np.ndarray, angle: float) -> np.ndarray:
    if angle == 0:
        return img
    rot_map = {
        90.0: cv2.ROTATE_90_CLOCKWISE,
        180.0: cv2.ROTATE_180,
        270.0: cv2.ROTATE_90_COUNTERCLOCKWISE,
    }
    if angle in rot_map:
        return cv2.rotate(img, rot_map[angle])

    h, w = img.shape[:2]
    mat = cv2.getRotationMatrix2D((w / 2.0, h / 2.0), angle, 1.0)
    fill = 255 if img.ndim == 2 else (255, 255, 255)
    return cv2.warpAffine(
        img,
        mat,
        (w, h),
        flags=cv2.INTER_CUBIC,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=fill,
    )


def _try_detector(detector: cv2.QRCodeDetector, img: np.ndarray) -> str | None:
    try:
        data, points, _ = detector.detectAndDecode(img)
        if data and data.strip():
            return data.strip()
        if points is not None and len(points) > 0:
            try:
                straight = detector.decode(img, points)
                if straight and straight.strip():
                    return straight.strip()
            except Exception:
                pass
    except Exception:
        pass

    if pyzbar_decode is not None:
        try:
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if img.ndim == 3 else img
            decoded_objs = pyzbar_decode(gray)
            for obj in decoded_objs or []:
                raw_val = getattr(obj, "data", b"")
                txt = (
                    raw_val.decode("utf-8", errors="ignore").strip()
                    if isinstance(raw_val, (bytes, bytearray))
                    else str(raw_val).strip()
                )
                if txt:
                    return txt
        except Exception:
            pass

    return None


def _timed_out(start_ts: float) -> bool:
    return (time.monotonic() - start_ts) >= MAX_DECODE_SECONDS


def _build_variants(bgr: np.ndarray) -> list[np.ndarray]:
    h, w = bgr.shape[:2]
    variants: list[np.ndarray] = []

    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    padded = _add_border(gray, 60)

    _, otsu = cv2.threshold(padded, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    adapt = cv2.adaptiveThreshold(
        padded, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 7
    )

    # Connect dots slightly for dot-style QR codes
    k_dot = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))
    dot_closed = cv2.morphologyEx(cv2.bitwise_not(otsu), cv2.MORPH_CLOSE, k_dot, iterations=1)
    dot_bin = cv2.bitwise_not(dot_closed)

    for cand in (otsu, adapt, dot_bin, cv2.bitwise_not(otsu)):
        variants.append(cv2.cvtColor(cand, cv2.COLOR_GRAY2BGR))

    # Center logo knock-out variants
    if h >= 60 and w >= 60:
        for ratio in (0.22, 0.30):
            bh, bw = max(12, int(h * ratio)), max(12, int(w * ratio))
            y1, x1 = (h - bh) // 2, (w - bw) // 2
            knocked = bgr.copy()
            knocked[y1 : y1 + bh, x1 : x1 + bw] = (255, 255, 255)
            k_gray = _add_border(cv2.cvtColor(knocked, cv2.COLOR_BGR2GRAY), 60)
            _, k_otsu = cv2.threshold(k_gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            variants.append(cv2.cvtColor(k_otsu, cv2.COLOR_GRAY2BGR))

    return variants


def decode_qr_from_image(file_bytes: bytes) -> str | None:
    """Decode QR code from image bytes using OpenCV + optional pyzbar."""
    if not file_bytes:
        return None

    start_ts = time.monotonic()

    try:
        pil_img = Image.open(io.BytesIO(file_bytes))
        pil_img.load()
    except Exception:
        return None

    bgr = _pil_to_bgr(pil_img)
    h, w = bgr.shape[:2]
    if max(h, w) > 1000:
        bgr = _resize_scale(bgr, 1000.0 / max(h, w))

    detector = cv2.QRCodeDetector()

    # Pass 1: Direct, bordered, multi-scale
    for pad in (0, 60):
        bordered = _add_border(bgr, pad)
        for scale in (1.0, 1.8):
            if _timed_out(start_ts):
                return None
            found = _try_detector(detector, _resize_scale(bordered, scale))
            if found:
                return found

    # Pass 2: Threshold, dot-closing, and center-logo knock-out variants
    for var_bgr in _build_variants(bgr):
        if _timed_out(start_ts):
            return None
        found = _try_detector(detector, var_bgr)
        if found:
            return found

    # Pass 3: Key rotations
    rot_base = _add_border(bgr, 60)
    for angle in (90.0, 180.0, 270.0):
        if _timed_out(start_ts):
            return None
        found = _try_detector(detector, _rotate_image(rot_base, angle))
        if found:
            return found

    return None


def _extract_pdf_text(file_bytes: bytes) -> str:
    try:
        from pypdf import PdfReader  # type: ignore

        reader = PdfReader(io.BytesIO(file_bytes))
        pages_text = [(page.extract_text() or "").strip() for page in reader.pages[:15]]
        joined = "\n".join(t for t in pages_text if t).strip()
        if len(joined) >= 20:
            return joined
    except Exception:
        pass

    try:
        from PyPDF2 import PdfReader as LegacyPdfReader  # type: ignore

        reader = LegacyPdfReader(io.BytesIO(file_bytes))
        pages_text = [(page.extract_text() or "").strip() for page in reader.pages[:15]]
        joined = "\n".join(t for t in pages_text if t).strip()
        if len(joined) >= 20:
            return joined
    except Exception:
        pass

    raw_txt = file_bytes.decode("latin-1", errors="ignore")
    chunks = re.findall(r"\(([^()\\]{3,200})\)", raw_txt)
    cleaned_chunks = [re.sub(r"\s+", " ", c).strip() for c in chunks if re.search(r"[A-Za-z0-9]", c)]
    return " ".join(cleaned_chunks)


def extract_text_from_document(file_bytes: bytes, filename: str = "") -> str:
    """Extract readable text or QR content from uploaded document bytes."""
    if not file_bytes:
        return ""

    name_lower = (filename or "").lower()

    if name_lower.endswith((".txt", ".csv", ".log", ".md", ".json", ".xml", ".html")):
        for enc in ("utf-8", "latin-1", "cp1252"):
            try:
                return file_bytes.decode(enc).strip()[:10000]
            except Exception:
                continue

    if name_lower.endswith(".pdf") or file_bytes[:4] == b"%PDF":
        pdf_text = _extract_pdf_text(file_bytes)
        if pdf_text:
            return pdf_text[:10000]

    try:
        pil_img = Image.open(io.BytesIO(file_bytes))
        pil_img.load()
        qr_text = decode_qr_from_image(file_bytes)
        if qr_text:
            return qr_text
    except Exception:
        pass

    chars: list[str] = []
    for b in file_bytes:
        if 32 <= b <= 126 or b in (10, 13, 9):
            chars.append(chr(b))
        else:
            chars.append(" ")
    cleaned = " ".join("".join(chars).split())
    return cleaned[:10000]
