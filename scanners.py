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
    border_val = 255 if img.ndim == 2 else (255, 255, 255)
    return cv2.copyMakeBorder(img, pad, pad, pad, pad, cv2.BORDER_CONSTANT, value=border_val)


def _resize_scale(img: np.ndarray, scale: float) -> np.ndarray:
    if scale == 1.0:
        return img
    interp = cv2.INTER_CUBIC if scale > 1.0 else cv2.INTER_AREA
    return cv2.resize(img, None, fx=scale, fy=scale, interpolation=interp)


def _rotate_image(img: np.ndarray, angle: float) -> np.ndarray:
    if angle == 0:
        return img
    if angle == 90:
        return cv2.rotate(img, cv2.ROTATE_90_CLOCKWISE)
    if angle == 180:
        return cv2.rotate(img, cv2.ROTATE_180)
    if angle == 270:
        return cv2.rotate(img, cv2.ROTATE_90_COUNTERCLOCKWISE)

    h, w = img.shape[:2]
    center = (w / 2.0, h / 2.0)
    mat = cv2.getRotationMatrix2D(center, angle, 1.0)
    return cv2.warpAffine(
        img,
        mat,
        (w, h),
        flags=cv2.INTER_CUBIC,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=(255, 255, 255) if img.ndim == 3 else 255,
    )


def _sharpen_gray(gray: np.ndarray) -> np.ndarray:
    blurred = cv2.GaussianBlur(gray, (0, 0), sigmaX=1.2)
    return cv2.addWeighted(gray, 1.8, blurred, -0.8, 0)


def _logo_neutralized_variants(bgr: np.ndarray) -> list[np.ndarray]:
    """Neutralize central logo area (e.g., Instagram logo) to help QR detection."""
    h, w = bgr.shape[:2]
    if h < 40 or w < 40:
        return []

    variants: list[np.ndarray] = []
    for ratio in (0.18, 0.24, 0.30):
        box_h = max(8, int(h * ratio))
        box_w = max(8, int(w * ratio))
        y1 = (h - box_h) // 2
        y2 = y1 + box_h
        x1 = (w - box_w) // 2
        x2 = x1 + box_w

        white_patch = bgr.copy()
        white_patch[y1:y2, x1:x2] = (255, 255, 255)
        variants.append(_add_border(white_patch, 60))

        blurred_center = bgr.copy()
        roi = blurred_center[y1:y2, x1:x2]
        blurred_center[y1:y2, x1:x2] = cv2.GaussianBlur(roi, (17, 17), 0)
        variants.append(_add_border(blurred_center, 60))

    return variants


def _dot_qr_variants(bgr: np.ndarray) -> list[np.ndarray]:
    """Generate binary/morphological variants tailored for colored/dot-style QR codes."""
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV)
    _, sat, val = cv2.split(hsv)

    # Combine brightness darkness with color saturation so colored dots stand out on white
    combined = cv2.min(gray, cv2.bitwise_not(sat))
    combined = _add_border(combined, 60)

    _, th_otsu = cv2.threshold(combined, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    th_adapt = cv2.adaptiveThreshold(
        combined, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 21, 6
    )

    out: list[np.ndarray] = [th_otsu, th_adapt, _add_border(val, 60)]
    for ksize in ((3, 3), (4, 4), (5, 5)):
        kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, ksize)
        out.append(cv2.morphologyEx(th_otsu, cv2.MORPH_CLOSE, kernel, iterations=1))
        out.append(cv2.morphologyEx(th_adapt, cv2.MORPH_CLOSE, kernel, iterations=1))

    return out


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


def _decode_advanced_opencv(bgr: np.ndarray) -> str | None:
    detector = cv2.QRCodeDetector()

    # Stage 1: Direct + border + multi-scale pass
    for pad in (0, 30, 60, 100):
        bordered = _add_border(bgr, pad)
        for scale in (1.0, 1.5, 2.0, 3.0):
            found = _try_detector(detector, _resize_scale(bordered, scale))
            if found:
                return found

    # Stage 2: Grayscale contrast, sharpening, Otsu & adaptive threshold
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    gray_padded = _add_border(gray, 60)

    clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8)).apply(gray_padded)
    sharp = _sharpen_gray(gray_padded)
    _, otsu = cv2.threshold(gray_padded, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    adapt = cv2.adaptiveThreshold(
        gray_padded, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 25, 8
    )

    k_small = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (2, 2))
    k_med = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
    closed_otsu = cv2.morphologyEx(otsu, cv2.MORPH_CLOSE, k_small, iterations=1)
    closed_adapt = cv2.morphologyEx(adapt, cv2.MORPH_CLOSE, k_med, iterations=1)

    candidates_2d = [
        clahe,
        sharp,
        otsu,
        adapt,
        closed_otsu,
        closed_adapt,
        cv2.bitwise_not(otsu),
        cv2.bitwise_not(closed_otsu),
    ]

    for cand in candidates_2d:
        cand_bgr = cv2.cvtColor(cand, cv2.COLOR_GRAY2BGR)
        for scale in (1.0, 2.0):
            found = _try_detector(detector, _resize_scale(cand_bgr, scale))
            if found:
                return found

    # Stage 2.5: Logo-neutralized & colored-dot morphological variants
    for logo_var in _logo_neutralized_variants(bgr):
        for scale in (1.0, 1.5, 2.0):
            found = _try_detector(detector, _resize_scale(logo_var, scale))
            if found:
                return found

    for dot_var in _dot_qr_variants(bgr):
        dot_bgr = cv2.cvtColor(dot_var, cv2.COLOR_GRAY2BGR)
        for scale in (1.0, 1.5, 2.0):
            found = _try_detector(detector, _resize_scale(dot_bgr, scale))
            if found:
                return found

    # Stage 3: Light rotation check for tilted/skewed QR codes
    base_rot = _add_border(bgr, 80)
    for angle in (-15.0, 15.0, 90.0, 180.0, 270.0):
        rotated = _rotate_image(base_rot, angle)
        for scale in (1.0, 2.0):
            found = _try_detector(detector, _resize_scale(rotated, scale))
            if found:
                return found

    return None


def decode_qr_from_image(file_bytes: bytes) -> str | None:
    """Decode QR code from raw bytes using multi-stage local OpenCV + PIL processing."""
    if not file_bytes:
        return None

    try:
        pil_img = Image.open(io.BytesIO(file_bytes))
        pil_img.load()
    except Exception:
        return None

    bgr = _pil_to_bgr(pil_img)
    return _decode_advanced_opencv(bgr)
