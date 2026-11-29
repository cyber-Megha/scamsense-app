import io
import cv2
import numpy as np
from PIL import Image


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


def _sharpen_gray(gray: np.ndarray) -> np.ndarray:
    blurred = cv2.GaussianBlur(gray, (0, 0), sigmaX=1.2)
    return cv2.addWeighted(gray, 1.8, blurred, -0.8, 0)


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


def _build_channel_variants(bgr: np.ndarray) -> list[np.ndarray]:
    """Extract high-contrast binary & dot-bridged variants across color/HSV channels."""
    h, w = bgr.shape[:2]
    k_base = max(3, min(9, int(min(h, w) * 0.012)))
    if k_base % 2 == 0:
        k_base += 1

    b_ch, g_ch, r_ch = cv2.split(bgr)
    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)
    _, sat, val = cv2.split(hsv)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)

    sat_dark = cv2.min(gray, cv2.bitwise_not(sat))
    sources = [gray, val, sat_dark, r_ch, g_ch, b_ch]

    variants: list[np.ndarray] = []
    kernel_close = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k_base, k_base))
    kernel_dilate = cv2.getStructuringElement(
        cv2.MORPH_RECT, (max(2, k_base - 1), max(2, k_base - 1))
    )

    for src in sources:
        padded = _add_border(src, 70)
        _, otsu = cv2.threshold(padded, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        adapt = cv2.adaptiveThreshold(
            padded, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 25, 7
        )

        closed_otsu = cv2.morphologyEx(otsu, cv2.MORPH_CLOSE, kernel_close, iterations=1)
        closed_adapt = cv2.morphologyEx(adapt, cv2.MORPH_CLOSE, kernel_close, iterations=1)
        eroded_dark = cv2.erode(closed_otsu, kernel_dilate, iterations=1)

        for cand in (
            otsu,
            adapt,
            closed_otsu,
            closed_adapt,
            eroded_dark,
            cv2.bitwise_not(closed_otsu),
        ):
            variants.append(cv2.cvtColor(cand, cv2.COLOR_GRAY2BGR))

    return variants


def _build_logo_variants(bgr: np.ndarray) -> list[np.ndarray]:
    """Mask central logo regions at multiple ratios to expose surrounding QR modules."""
    h, w = bgr.shape[:2]
    if h < 50 or w < 50:
        return []

    out: list[np.ndarray] = []
    for ratio in (0.16, 0.22, 0.28, 0.34):
        bh = max(10, int(h * ratio))
        bw = max(10, int(w * ratio))
        y1, x1 = (h - bh) // 2, (w - bw) // 2
        y2, x2 = y1 + bh, x1 + bw

        white_masked = bgr.copy()
        white_masked[y1:y2, x1:x2] = (255, 255, 255)
        out.append(_add_border(white_masked, 70))

        blurred_masked = bgr.copy()
        blurred_masked[y1:y2, x1:x2] = cv2.GaussianBlur(
            blurred_masked[y1:y2, x1:x2], (17, 17), 0
        )
        out.append(_add_border(blurred_masked, 70))

        gray = cv2.cvtColor(white_masked, cv2.COLOR_BGR2GRAY)
        pgray = _add_border(gray, 70)
        _, th = cv2.threshold(pgray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        k = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
        closed = cv2.morphologyEx(th, cv2.MORPH_CLOSE, k, iterations=1)
        out.append(cv2.cvtColor(closed, cv2.COLOR_GRAY2BGR))

    return out


def decode_qr_from_image(file_bytes: bytes) -> str | None:
    """Decode standard, stylized, dot, or logo-embedded QR codes locally via PIL + OpenCV."""
    if not file_bytes:
        return None

    try:
        pil_img = Image.open(io.BytesIO(file_bytes))
        pil_img.load()
    except Exception:
        return None

    bgr = _pil_to_bgr(pil_img)
    detector = cv2.QRCodeDetector()

    # Pass 1: Direct, bordered, multi-scale
    for pad in (0, 40, 80, 120):
        base = _add_border(bgr, pad)
        for scale in (1.0, 1.5, 2.0, 3.0):
            found = _try_detector(detector, _resize_scale(base, scale))
            if found:
                return found

    # Pass 2: Grayscale contrast, sharpening & morphological pass
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    gray_padded = _add_border(gray, 70)
    clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8)).apply(gray_padded)
    sharp = _sharpen_gray(gray_padded)
    for g_cand in (clahe, sharp):
        g_bgr = cv2.cvtColor(g_cand, cv2.COLOR_GRAY2BGR)
        for scale in (1.0, 2.0):
            found = _try_detector(detector, _resize_scale(g_bgr, scale))
            if found:
                return found

    # Pass 3: Multi-channel & morphological dot reconstruction
    for var_bgr in _build_channel_variants(bgr):
        for scale in (1.0, 2.0):
            found = _try_detector(detector, _resize_scale(var_bgr, scale))
            if found:
                return found

    # Pass 4: Central logo neutralization
    for logo_bgr in _build_logo_variants(bgr):
        for scale in (1.0, 1.5, 2.5):
            found = _try_detector(detector, _resize_scale(logo_bgr, scale))
            if found:
                return found

    # Pass 5: Rotations for tilted QR codes
    rot_base = _add_border(bgr, 80)
    for angle in (-15.0, 15.0, 90.0, 180.0, 270.0):
        rotated = _rotate_image(rot_base, angle)
        for scale in (1.0, 2.0):
            found = _try_detector(detector, _resize_scale(rotated, scale))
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
