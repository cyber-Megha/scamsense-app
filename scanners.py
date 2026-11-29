import os
import io
import re
import time
import base64
import requests
import PyPDF2
import cv2
import numpy as np
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from PIL import Image, ImageOps, ImageEnhance
from google import genai

try:
    from pyzbar.pyzbar import decode as pyzbar_decode
except Exception:
    pyzbar_decode = None

GEMINI_KEY = (os.getenv("GEMINI_API_KEY") or "").strip()
OPENROUTER_KEY = (os.getenv("OPENROUTER_API_KEY") or "").strip()
GROQ_KEY = (os.getenv("GROQ_API_KEY") or "").strip()

gemini_client = genai.Client(api_key=GEMINI_KEY) if GEMINI_KEY else None

QR_VISION_PROMPT = (
    "Read this stylized, dot-pattern, or logo-embedded QR code carefully and extract the exact full "
    "decoded URL, UPI URI, or text string character-by-character without guessing or altering characters. "
    "Return ONLY the raw decoded string with no markdown or extra explanation. "
    "If there is truly no readable QR code in the image, return NONE."
)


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
        flags=re.IGNORECASE
    )
    if uri_match:
        return uri_match.group(0).rstrip(".,;:!?)]}>\"'")
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    return lines[0] if lines else None


def _extract_text_from_gemini_response(resp) -> str | None:
    if not resp:
        return None
    txt = getattr(resp, "text", None)
    if isinstance(txt, str) and txt.strip():
        return txt.strip()
    try:
        candidates = getattr(resp, "candidates", None) or []
        for cand in candidates:
            content = getattr(cand, "content", None)
            parts = getattr(content, "parts", None) or []
            for part in parts:
                p_text = getattr(part, "text", None)
                if isinstance(p_text, str) and p_text.strip():
                    return p_text.strip()
    except Exception:
        pass
    return None


def _prepare_resized_jpeg_bytes(file_bytes: bytes, max_side: int = 800) -> tuple[Image.Image, bytes]:
    img = Image.open(io.BytesIO(file_bytes)).convert("RGB")
    w, h = img.size
    if max(w, h) > max_side:
        scale = max_side / float(max(w, h))
        img = img.resize((max(1, int(w * scale)), max(1, int(h * scale))))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85)
    return img, buf.getvalue()


def _build_image_variants(file_bytes: bytes) -> list[Image.Image]:
    pil_img = Image.open(io.BytesIO(file_bytes)).convert("RGB")
    max_side = 1280
    w, h = pil_img.size
    if max(w, h) > max_side:
        scale = max_side / float(max(w, h))
        pil_img = pil_img.resize((max(1, int(w * scale)), max(1, int(h * scale))))

    bordered = ImageOps.expand(pil_img, border=40, fill="white")
    gray = ImageOps.grayscale(bordered)
    inverted = ImageOps.invert(gray)
    high_contrast = ImageEnhance.Contrast(gray).enhance(1.8)

    return [pil_img, bordered, gray, inverted, high_contrast]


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


def _decode_with_cv2(variants: list[Image.Image]) -> str | None:
    detector = cv2.QRCodeDetector()
    for img in variants[:3]:
        for angle in (0, 90, 180, 270):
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


def _decode_via_gemini(pil_img: Image.Image) -> str | None:
    if not gemini_client:
        return None
    for attempt in range(2):
        try:
            response = gemini_client.models.generate_content(
                model="gemini-3.8-flash",
                contents=[QR_VISION_PROMPT, pil_img],
            )
            raw_text = _extract_text_from_gemini_response(response)
            print("GEMINI QR RAW:", repr(raw_text))
            clean = _clean_decoded_payload(raw_text)
            if clean:
                return clean
            return None
        except Exception as e:
            print("GEMINI QR ERROR:", attempt + 1, repr(e))
            if "503" in str(e) and attempt == 0:
                time.sleep(1.0)
                continue
            return None
    return None


def _decode_via_openrouter(jpeg_bytes: bytes) -> str | None:
    if not OPENROUTER_KEY:
        return None
    b64_img = base64.b64encode(jpeg_bytes).decode("utf-8")
    data_url = f"data:image/jpeg;base64,{b64_img}"
    models = [
        "qwen/qwen2.5-vl-72b-instruct:free",
        "meta-llama/llama-3.2-11b-vision-instruct:free",
    ]
    headers = {
        "Authorization": f"Bearer {OPENROUTER_KEY}",
        "Content-Type": "application/json",
    }
    for model_name in models:
        try:
            resp = requests.post(
                "https://openrouter.ai/api/v1/chat/completions",
                headers=headers,
                json={
                    "model": model_name,
                    "temperature": 0,
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": QR_VISION_PROMPT},
                                {"type": "image_url", "image_url": {"url": data_url}},
                            ],
                        }
                    ],
                },
                timeout=7,
            )
            if resp.status_code == 200:
                data = resp.json()
                content = (
                    (((data.get("choices") or [{}])[0]).get("message") or {}).get("content")
                )
                print("OPENROUTER QR RAW:", model_name, repr(content))
                clean = _clean_decoded_payload(content)
                if clean:
                    return clean
            else:
                print("OPENROUTER QR STATUS:", model_name, resp.status_code)
        except Exception as e:
            print("OPENROUTER QR ERROR:", model_name, repr(e))
            continue
    return None


def _decode_via_groq(jpeg_bytes: bytes) -> str | None:
    if not GROQ_KEY:
        return None
    b64_img = base64.b64encode(jpeg_bytes).decode("utf-8")
    data_url = f"data:image/jpeg;base64,{b64_img}"
    models = [
        "llama-3.2-90b-vision-preview",
        "llama-3.2-11b-vision-preview",
    ]
    for model_name in models:
        try:
            resp = requests.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {GROQ_KEY}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model_name,
                    "temperature": 0,
                    "messages": [
                        {
                            "role": "user",
                            "content": [
                                {"type": "text", "text": QR_VISION_PROMPT},
                                {"type": "image_url", "image_url": {"url": data_url}},
                            ],
                        }
                    ],
                },
                timeout=7,
            )
            if resp.status_code == 200:
                data = resp.json()
                content = (
                    (((data.get("choices") or [{}])[0]).get("message") or {}).get("content")
                )
                print("GROQ QR RAW:", model_name, repr(content))
                clean = _clean_decoded_payload(content)
                if clean:
                    return clean
            else:
                print("GROQ QR STATUS:", model_name, resp.status_code)
        except Exception as e:
            print("GROQ QR ERROR:", model_name, repr(e))
            continue
    return None


def _vision_qr_worker(file_bytes: bytes) -> str | None:
    try:
        pil_img, jpeg_bytes = _prepare_resized_jpeg_bytes(file_bytes, max_side=800)
    except Exception:
        return None

    res = _decode_via_gemini(pil_img)
    if res:
        return res

    res = _decode_via_openrouter(jpeg_bytes)
    if res:
        return res

    res = _decode_via_groq(jpeg_bytes)
    if res:
        return res

    return None


def decode_qr_from_image(file_bytes: bytes) -> str | None:
    if not file_bytes:
        return None

    try:
        variants = _build_image_variants(file_bytes)
    except Exception:
        variants = []

    if variants:
        zbar_res = _decode_with_pyzbar(variants)
        if zbar_res:
            return zbar_res

        cv_res = _decode_with_cv2(variants)
        if cv_res:
            return cv_res

    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(_vision_qr_worker, file_bytes)
            return fut.result(timeout=20.0)
    except FuturesTimeoutError:
        print("QR WORKER TIMEOUT")
        return None
    except Exception as e:
        print("QR WORKER ERROR:", repr(e))
        return None
