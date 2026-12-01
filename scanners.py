from __future__ import annotations

import io
import time
import cv2
import numpy as np
from PIL import Image

MAX_DECODE_SECONDS = 7.5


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
        data, _, _ = detector.detectAndDecode(img)
        if data and data.strip():
            return data.strip()
    except Exception:
        pass

    try:
        ok, decoded_list, _, _ = detector.detectAndDecodeMulti(img)
        if ok and decoded_list:
            for item in decoded_list:
                if item and item.strip():
                    return item.strip()
    except Exception:
        pass

    return None


def _timed_out(start_ts: float) -> bool:
    return (time.monotonic() - start_ts) >= MAX_DECODE_SECONDS


def _build_variants(bgr: np.ndarray) -> list[np.ndarray]:
    h, w = bgr.shape[:2]
    variants: list[np.ndarray] = []

    b_ch, g_ch, r_ch = cv2.split(bgr)
    min_rgb = np.minimum(np.minimum(r_ch, g_ch), b_ch)
    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)
    _, sat, val = cv2.split(hsv)

    module_signal = np.minimum(min_rgb, cv2.bitwise_not(sat))
    k_size = max(3, min(11, int(min(h, w) * 0.015)))
    if k_size % 2 == 0:
        k_size += 1
    k_close = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k_size, k_size))

    for src in (module_signal, val, r_ch, b_ch):
        padded = _add_border(src, 60)
        _, otsu = cv2.threshold(padded, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        adapt = cv2.adaptiveThreshold(
            padded, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 25, 6
        )
        closed = cv2.morphologyEx(otsu, cv2.MORPH_CLOSE, k_close, iterations=1)
        for cand in (otsu, adapt, closed):
            variants.append(cv2.cvtColor(cand, cv2.COLOR_GRAY2BGR))

    # Center logo mask candidates
    if h >= 50 and w >= 50:
        for ratio in (0.20, 0.28):
            bh, bw = max(10, int(h * ratio)), max(10, int(w * ratio))
            y1, x1 = (h - bh) // 2, (w - bw) // 2
            knocked = bgr.copy()
            knocked[y1 : y1 + bh, x1 : x1 + bw] = (255, 255, 255)
            variants.append(_add_border(knocked, 60))

    return variants


def decode_qr_from_image(file_bytes: bytes) -> str | None:
    """Decode QR code from image bytes using PIL + OpenCV."""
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
    if max(h, w) > 1400:
        bgr = _resize_scale(bgr, 1400.0 / max(h, w))

    detector = cv2.QRCodeDetector()

    # Pass 1: Direct, bordered, multi-scale
    for pad in (0, 40, 80):
        bordered = _add_border(bgr, pad)
        for scale in (1.0, 1.5, 2.5):
            if _timed_out(start_ts):
                return None
            found = _try_detector(detector, _resize_scale(bordered, scale))
            if found:
                return found

    # Pass 2: Channel/threshold/dot-close/logo-mask variants
    for var_bgr in _build_variants(bgr):
        if _timed_out(start_ts):
            return None
        found = _try_detector(detector, var_bgr)
        if found:
            return found

    # Pass 3: Rotations
    rot_base = _add_border(bgr, 60)
    for angle in (-15.0, 15.0, 90.0, 180.0, 270.0):
        if _timed_out(start_ts):
            return None
        found = _try_detector(detector, _rotate_image(rot_base, angle))
        if found:
            return found

    return None


def extract_text_from_document(file_bytes: bytes, filename: str = "") -> str:
    """Extract readable text or QR content from uploaded document bytes."""
    if not file_bytes:
        return ""

    name_lower = (filename or "").lower()

    if name_lower.endswith((".txt", ".csv", ".log", ".md", ".json", ".xml", ".html")):
        for enc in ("utf-8", "latin-1", "cp1252"):
            try:
                return file_bytes.decode(enc).strip()
            except Exception:
                continue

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
