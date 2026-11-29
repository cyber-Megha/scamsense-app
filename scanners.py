import io
import re
import PyPDF2
import cv2
import numpy as np
from PIL import Image, ImageOps, ImageEnhance, ImageFilter

try:
    from pyzbar.pyzbar import decode as pyzbar_decode
except Exception:
    pyzbar_decode = None


def extract_text_from_document(file_bytes: bytes, filename: str) -> str:
    name = (filename or "").lower()
    if name.endswith(".pdf"):
        try:
            pdf_reader = PyPDF2.PdfReader(io.BytesIO(file_bytes))
            pages_text = [(page.extract_text() or "") for page in pdf_reader.pages]
            return "\n".join(pages_text).strip()
        except Exception as e:
            return f"Could not parse PDF content: {e}"
    if name.endswith(".txt"):
        return file_bytes.decode("utf-8", errors="ignore")
    return "Unsupported document format. Please upload PDF or TXT."


def _clean_decoded_payload(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = str(raw).strip()
    if not cleaned or cleaned.upper() in ("NONE", "NULL", "N/A", "NOT FOUND", "UNREADABLE"):
        return None
    uri_match = re.search(
        r"(?:https?://|www\.|upi://|mailto:|tel:|sms:)[^\s<>\"']+",
        cleaned,
        flags=re.IGNORECASE,
    )
    if uri_match:
        return uri_match.group(0).rstrip(".,;:!?)]}>\"'")
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    return lines[0] if lines else None


def classify_qr_image(pil_img: Image.Image) -> str:
    """
    Classifies QR image into:
    - "PATH_A_STANDARD": clean/standard QR without heavy logo/stylization/blur
    - "PATH_B_STYLIZED": logo-embedded, dot-patterned, blurry, colored/stylized, or distinct QR
    """
    try:
        gray = np.array(pil_img.convert("L"))
        h, w = gray.shape
        if h < 80 or w < 80:
            return "PATH_B_STYLIZED"

        # 1. Sharpness / blur check
        lap_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
        if lap_var < 120.0:
            return "PATH_B_STYLIZED"

        # 2. Color / logo / stylized pattern check
        rgb = np.array(pil_img.convert("RGB"))
        max_ch = rgb.max(axis=2).astype(np.int16)
        min_ch = rgb.min(axis=2).astype(np.int16)
        colorful_ratio = float(np.mean((max_ch - min_ch) > 45))
        if colorful_ratio > 0.08:
            return "PATH_B_STYLIZED"

        # 3. Center area check (logos or stylized centers often alter center contrast)
        cy1, cy2 = int(h * 0.30), int(h * 0.70)
        cx1, cx2 = int(w * 0.30), int(w * 0.70)
        center_patch = gray[cy1:cy2, cx1:cx2]
        if center_patch.size > 0 and float(center_patch.std()) < 35.0:
            return "PATH_B_STYLIZED"

        return "PATH_A_STANDARD"
    except Exception:
        return "PATH_B_STYLIZED"


def _build_path_a_variants(pil_img: Image.Image) -> list[Image.Image]:
    base = pil_img.copy()
    w, h = base.size
    if max(w, h) > 1080:
        scale = 1080 / float(max(w, h))
        base = base.resize((max(1, int(w * scale)), max(1, int(h * scale))))

    bordered = ImageOps.expand(base, border=36, fill="white")
    gray = ImageOps.grayscale(bordered)
    return [base, bordered, gray]


def _build_path_b_variants(pil_img: Image.Image) -> list[Image.Image]:
    base = pil_img.copy()
    w, h = base.size
    if max(w, h) > 1280:
        scale = 1280 / float(max(w, h))
        base = base.resize((max(1, int(w * scale)), max(1, int(h * scale))))

    bordered = ImageOps.expand(base, border=48, fill="white")
    gray = ImageOps.grayscale(bordered)
    inverted = ImageOps.invert(gray)
    high_contrast = ImageEnhance.Contrast(gray).enhance(2.2)
    sharpened = high_contrast.filter(ImageFilter.SHARPEN)
    binarized = high_contrast.point(lambda p: 255 if p > 140 else 0)

    gray_arr = np.array(gray, dtype=np.uint8)
    adaptive = cv2.adaptiveThreshold(
        gray_arr, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 25, 8
    )
    adaptive_pil = Image.fromarray(adaptive)

    return [base, bordered, gray, high_contrast, sharpened, binarized, adaptive_pil, inverted]


def _decode_with_pyzbar(variants: list[Image.Image]) -> str | None:
    if not pyzbar_decode:
        return None
    for img in variants:
        try:
            decoded_items = pyzbar_decode(img)
            for item in decoded_items or []:
                raw_text = (item.data or b"").decode("utf-8", errors="ignore")
                clean = _clean_decoded_payload(raw_text)
                if clean:
                    return clean
        except Exception:
            continue
    return None


def _decode_with_cv2(variants: list[Image.Image], angles=(0, 90, 180, 270)) -> str | None:
    detector = cv2.QRCodeDetector()
    for img in variants[:4]:
        for angle in angles:
            rotated = img.rotate(angle, expand=True) if angle else img
            try:
                arr = np.array(rotated.convert("RGB"))
                data, _, _ = detector.detectAndDecode(arr)
                clean = _clean_decoded_payload(data)
                if clean:
                    return clean
            except Exception:
                continue
    return None


def _decode_path_a_standard(pil_img: Image.Image) -> str | None:
    variants = _build_path_a_variants(pil_img)
    res = _decode_with_pyzbar(variants)
    if res:
        print("DECODED VIA PATH A (PYZBAR)")
        return res
    res = _decode_with_cv2(variants, angles=(0, 90, 180, 270))
    if res:
        print("DECODED VIA PATH A (CV2)")
        return res
    return None


def _decode_path_b_stylized(pil_img: Image.Image) -> str | None:
    variants = _build_path_b_variants(pil_img)
    res = _decode_with_pyzbar(variants)
    if res:
        print("DECODED VIA PATH B (PYZBAR)")
        return res
    res = _decode_with_cv2(variants, angles=(0, 90, 180, 270))
    if res:
        print("DECODED VIA PATH B (CV2)")
        return res
    return None


def decode_qr_from_image(file_bytes: bytes) -> str | None:
    if not file_bytes:
        return None

    try:
        base_img = Image.open(io.BytesIO(file_bytes)).convert("RGB")
    except Exception:
        return None

    route = classify_qr_image(base_img)
    print("QR CLASSIFIER ROUTE:", route)

    if route == "PATH_A_STANDARD":
        res_a = _decode_path_a_standard(base_img)
        if res_a:
            return res_a
        res_b = _decode_path_b_stylized(base_img)
        if res_b:
            return res_b
    else:
        res_b = _decode_path_b_stylized(base_img)
        if res_b:
            return res_b
        res_a = _decode_path_a_standard(base_img)
        if res_a:
            return res_a

    return None
