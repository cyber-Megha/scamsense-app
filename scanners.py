import io
import time
import cv2
import numpy as np
from PIL import Image

MAX_DECODE_SECONDS = 9.0


def _pil_to_bgr(pil_img: Image.Image) -> np.ndarray:
    """Convert PIL image (including RGBA/transparency/palette) into clean BGR uint8 array."""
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


def _extract_qr_roi_candidates(bgr: np.ndarray) -> list[np.ndarray]:
    """Find outer bounding box of QR modules/dots/finders and return cropped + logo-masked views."""
    h, w = bgr.shape[:2]
    if h < 40 or w < 40:
        return []

    b_ch, g_ch, r_ch = cv2.split(bgr)
    min_rgb = np.minimum(np.minimum(r_ch, g_ch), b_ch)
    fg = (min_rgb < 230).astype(np.uint8) * 255

    k_box = max(9, min(35, int(min(h, w) * 0.04)))
    if k_box % 2 == 0:
        k_box += 1
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (k_box, k_box))
    closed = cv2.morphologyEx(fg, cv2.MORPH_CLOSE, kernel, iterations=2)

    contours, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    if not contours:
        return []

    best_box = None
    best_score = 0.0
    img_area = float(h * w)
    for cnt in contours:
        x, y, cw, ch = cv2.boundingRect(cnt)
        area = float(cw * ch)
        if area < img_area * 0.12:
            continue
        aspect = min(cw, ch) / float(max(cw, ch))
        score = area * aspect
        if score > best_score:
            best_score = score
            best_box = (x, y, cw, ch)

    if not best_box:
        return []

    x, y, cw, ch = best_box
    margin = max(6, int(max(cw, ch) * 0.04))
    x1, y1 = max(0, x - margin), max(0, y - margin)
    x2, y2 = min(w, x + cw + margin), min(h, y + ch + margin)

    crop = bgr[y1:y2, x1:x2]
    if crop.size == 0:
        return []

    candidates: list[np.ndarray] = [_add_border(crop, 60)]
    ch_h, ch_w = crop.shape[:2]

    for ratio in (0.18, 0.26, 0.34):
        bh, bw = max(8, int(ch_h * ratio)), max(8, int(ch_w * ratio))
        cy1, cx1 = (ch_h - bh) // 2, (ch_w - bw) // 2
        masked = crop.copy()
        masked[cy1 : cy1 + bh, cx1 : cx1 + bw] = (255, 255, 255)
        candidates.append(_add_border(masked, 60))

    return candidates


def _complex_qr_variants(bgr: np.ndarray) -> list[np.ndarray]:
    """Build color-channel, dot-bridged, inpainted, and center-knockout variants."""
    h, w = bgr.shape[:2]
    variants: list[np.ndarray] = _extract_qr_roi_candidates(bgr)

    b_ch, g_ch, r_ch = cv2.split(bgr)
    min_rgb = np.minimum(np.minimum(r_ch, g_ch), b_ch)
    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)
    _, sat, val = cv2.split(hsv)
    lab_l, _, _ = cv2.split(cv2.cvtColor(bgr, cv2.COLOR_BGR2LAB))

    module_signal = np.minimum(min_rgb, cv2.bitwise_not(sat))
    k_size = max(3, min(13, int(min(h, w) * 0.016)))
    if k_size % 2 == 0:
        k_size += 1
    k_close = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k_size, k_size))
    k_small = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))

    for src in (module_signal, lab_l, val, r_ch, b_ch):
        padded = _add_border(src, 70)
        _, otsu = cv2.threshold(padded, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        adapt = cv2.adaptiveThreshold(
            padded, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 25, 6
        )

        closed_big = cv2.morphologyEx(otsu, cv2.MORPH_CLOSE, k_close, iterations=1)
        closed_adapt = cv2.morphologyEx(adapt, cv2.MORPH_CLOSE, k_small, iterations=1)
        dilated_dark = cv2.erode(closed_big, k_small, iterations=1)

        for cand in (otsu, closed_big, closed_adapt, dilated_dark, cv2.bitwise_not(closed_big)):
            variants.append(cv2.cvtColor(cand, cv2.COLOR_GRAY2BGR))

    # Central logo knockout + inpaint variants
    if h >= 50 and w >= 50:
        for ratio in (0.15, 0.22, 0.28, 0.35):
            bh, bw = max(10, int(h * ratio)), max(10, int(w * ratio))
            y1, x1 = (h - bh) // 2, (w - bw) // 2

            knocked = bgr.copy()
            knocked[y1 : y1 + bh, x1 : x1 + bw] = (255, 255, 255)
            variants.append(_add_border(knocked, 70))

            mask = np.zeros((h, w), dtype=np.uint8)
            mask[y1 : y1 + bh, x1 : x1 + bw] = 255
            inpainted = cv2.inpaint(bgr, mask, 5, cv2.INPAINT_TELEA)
            variants.append(_add_border(inpainted, 70))

            k_min = _add_border(
                np.minimum(
                    np.minimum(knocked[:, :, 2], knocked[:, :, 1]),
                    knocked[:, :, 0],
                ),
                70,
            )
            _, k_th = cv2.threshold(k_min, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            k_closed = cv2.morphologyEx(k_th, cv2.MORPH_CLOSE, k_close, iterations=1)
            variants.append(cv2.cvtColor(k_closed, cv2.COLOR_GRAY2BGR))

    return variants


def decode_qr_from_image(file_bytes: bytes) -> str | None:
    """Decode any QR code (normal, dense, dot, colored, rotated, or logo-embedded) locally."""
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

    # Pass 1: Direct, multi-border, multi-scale
    for pad in (0, 35, 70, 120):
        bordered = _add_border(bgr, pad)
        for scale in (1.0, 1.5, 2.0, 2.5, 3.5):
            if _timed_out(start_ts):
                return None
            found = _try_detector(detector, _resize_scale(bordered, scale))
            if found:
                return found

    # Pass 2: ROI crop, multi-channel, dot-closing, logo knockout & inpaint
    for var_bgr in _complex_qr_variants(bgr):
        for scale in (1.0, 1.5, 2.0):
            if _timed_out(start_ts):
                return None
            found = _try_detector(detector, _resize_scale(var_bgr, scale))
            if found:
                return found

    # Pass 3: Rotations
    rot_base = _add_border(bgr, 70)
    for angle in (-20.0, -10.0, 10.0, 20.0, 90.0, 180.0, 270.0):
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
