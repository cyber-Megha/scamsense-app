import io
import time
import cv2
import numpy as np
from PIL import Image

MAX_DECODE_SECONDS = 8.0


def _pil_to_bgr(pil_img: Image.Image) -> np.ndarray:
    """Convert PIL image (including RGBA/transparency) into clean BGR uint8 array."""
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


def _complex_qr_variants(bgr: np.ndarray) -> list[np.ndarray]:
    """Generate dot-bridged, color-contrasted, and logo-knockout variants for complex QR codes."""
    h, w = bgr.shape[:2]
    variants: list[np.ndarray] = []

    # 1. Color/Saturation darkness map so colored dots stand out strongly on white
    b_ch, g_ch, r_ch = cv2.split(bgr)
    min_rgb = np.minimum(np.minimum(r_ch, g_ch), b_ch)
    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)
    _, sat, _ = cv2.split(hsv)

    # Dark or saturated modules become low values (0..255 inverted later for threshold)
    module_signal = np.minimum(min_rgb, cv2.bitwise_not(sat))
    padded_sig = _add_border(module_signal, 70)

    _, bin_otsu = cv2.threshold(padded_sig, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    bin_adapt = cv2.adaptiveThreshold(
        padded_sig, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 25, 6
    )

    k_size = max(3, min(11, int(min(h, w) * 0.015)))
    if k_size % 2 == 0:
        k_size += 1
    k_close = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k_size, k_size))
    k_bridge = cv2.getStructuringElement(cv2.MORPH_RECT, (k_size, k_size))

    for base_bin in (bin_otsu, bin_adapt):
        closed = cv2.morphologyEx(base_bin, cv2.MORPH_CLOSE, k_close, iterations=1)
        bridged = cv2.morphologyEx(closed, cv2.MORPH_CLOSE, k_bridge, iterations=1)
        for arr in (base_bin, closed, bridged, cv2.bitwise_not(closed)):
            variants.append(cv2.cvtColor(arr, cv2.COLOR_GRAY2BGR))

    # 2. Center-logo knockout + dot-bridging (handles central Instagram/brand logos)
    if h >= 50 and w >= 50:
        for ratio in (0.18, 0.25, 0.32):
            bh, bw = max(10, int(h * ratio)), max(10, int(w * ratio))
            y1, x1 = (h - bh) // 2, (w - bw) // 2
            knocked = bgr.copy()
            knocked[y1 : y1 + bh, x1 : x1 + bw] = (255, 255, 255)
            variants.append(_add_border(knocked, 70))

            k_b, k_g, k_r = cv2.split(knocked)
            k_min = _add_border(np.minimum(np.minimum(k_r, k_g), k_b), 70)
            _, k_th = cv2.threshold(k_min, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            k_closed = cv2.morphologyEx(k_th, cv2.MORPH_CLOSE, k_close, iterations=1)
            variants.append(cv2.cvtColor(k_closed, cv2.COLOR_GRAY2BGR))

    return variants


def decode_qr_from_image(file_bytes: bytes) -> str | None:
    """Decode normal and complex (dot, colored, logo-embedded) QR codes locally via PIL + OpenCV."""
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

    # Stage 1: Direct, bordered, multi-scale
    for pad in (0, 40, 80):
        bordered = _add_border(bgr, pad)
        for scale in (1.0, 1.5, 2.0, 3.0):
            if _timed_out(start_ts):
                return None
            found = _try_detector(detector, _resize_scale(bordered, scale))
            if found:
                return found

    # Stage 2: Complex QR variants (color-isolated dots, morphological bridge, logo knockout)
    for var_bgr in _complex_qr_variants(bgr):
        for scale in (1.0, 1.5, 2.0):
            if _timed_out(start_ts):
                return None
            found = _try_detector(detector, _resize_scale(var_bgr, scale))
            if found:
                return found

    # Stage 3: Rotations for tilted QR codes
    rot_base = _add_border(bgr, 70)
    for angle in (-15.0, 15.0, 90.0, 180.0, 270.0):
        if _timed_out(start_ts):
            return None
        found = _try_detector(detector, _rotate_image(rot_base, angle))
        if found:
            return found

    return None


def extract_text_from_document(file_bytes: bytes, filename: str = "") -> str:
    """Extract text from document bytes locally without external/blocked dependencies."""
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
