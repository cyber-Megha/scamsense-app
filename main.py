import os
import re
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from ai_engine import analyze_threat
from scanners import decode_qr_from_image, extract_text_from_document
from threat_intel import analyze_email_source, analyze_url_deep, check_email_domain_dns

app = FastAPI(title="ScamSense Zero-Trust Threat Engine", version="5.7")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Shared worker pool so we don't recreate executors per request or block on shutdown(wait=True)
_INTEL_EXECUTOR = ThreadPoolExecutor(max_workers=6)


def _safe_url_intel(url: str, timeout_sec: float = 7.5):
    try:
        fut = _INTEL_EXECUTOR.submit(analyze_url_deep, url)
        return fut.result(timeout=timeout_sec)
    except FuturesTimeoutError:
        return None
    except Exception:
        return None


def extract_and_scan_embedded_urls(text: str):
    try:
        urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', text or "")
        intel_reports = []
        seen = set()
        for raw_u in urls:
            clean_u = raw_u.rstrip(".,;:!?)]}>\"'")
            if not clean_u or clean_u in seen:
                continue
            seen.add(clean_u)
            rep = _safe_url_intel(clean_u, timeout_sec=4.5)
            if rep:
                intel_reports.append(rep)
            if len(intel_reports) >= 2:
                break
        return intel_reports if intel_reports else None
    except Exception:
        return None


@app.post("/api/scan/url")
async def scan_url(url: str = Form(...)):
    try:
        clean_url = (url or "").strip()
        if not clean_url:
            return {"status": "error", "message": "Please provide a valid URL."}
        deep_intel = _safe_url_intel(clean_url, timeout_sec=7.5)
        result = analyze_threat(
            content_type="Website URL",
            text_data=clean_url,
            extra_intel=deep_intel,
        )
        return {"status": "success", "url_intel": deep_intel, "data": result}
    except Exception as exc:
        return {"status": "error", "message": f"URL scan failed: {exc}"}


@app.post("/api/scan/qr")
async def scan_qr(file: UploadFile = File(...)):
    try:
        file_bytes = await file.read()
        if not file_bytes:
            return {"status": "error", "message": "Uploaded QR image is empty."}
        qr_payload = decode_qr_from_image(file_bytes)

        if not qr_payload:
            fallback_res = analyze_threat(
                content_type="QR Code Image (Stylized / Undecoded Payload)",
                text_data=(
                    "Uploaded QR image could not be decoded by standard/dot QR passes "
                    "(common with stylized dot, gradient, or logo QR codes). Inspect visual cues, "
                    "branding/logo context, and blind-QR scan risk."
                ),
                image_bytes=file_bytes,
                extra_intel=None,
            )
            return {
                "status": "success",
                "decoded_qr": "Undecoded / Stylized QR Image (Visual Inspection)",
                "url_intel": None,
                "data": fallback_res,
            }

        payload_str = qr_payload.strip()
        low_p = payload_str.lower()
        url_intel = None

        if low_p.startswith("upi://"):
            c_type = "UPI Payment QR Payload"
            focus_note = (
                "FORENSIC CHECK: Inspect UPI recipient/VPA, amount, payment/collect cues, "
                "and any visual/logo/screenshot disguise in the image."
            )
        elif re.search(r"(https?://|www\.|\.[a-z]{2,})", low_p) and " " not in payload_str:
            c_type = "QR Code URL Payload"
            url_intel = _safe_url_intel(payload_str, timeout_sec=6.5)
            focus_note = (
                "FORENSIC CHECK: Inspect decoded URL reputation, domain age, TLS, redirects, "
                "shorteners/wrappers/parameters, and whether any logo or visual disguise in the QR image "
                "mismatches or masks the true destination."
            )
        else:
            c_type = "QR Code Text / Raw Payload"
            focus_note = (
                "FORENSIC CHECK: Inspect decoded text/command/prompt for social engineering, lures, "
                "or hidden traps, along with any visual context in the image."
            )

        result = analyze_threat(
            content_type=c_type,
            text_data=f"Decoded QR Data: {payload_str}\n{focus_note}",
            image_bytes=file_bytes,
            extra_intel=url_intel,
        )
        return {"status": "success", "decoded_qr": payload_str, "url_intel": url_intel, "data": result}
    except Exception as exc:
        return {"status": "error", "message": f"QR scan failed: {exc}"}


@app.post("/api/scan/email")
async def scan_email(sender: str = Form(""), subject: str = Form(""), body: str = Form("")):
    try:
        s_clean = (sender or "").strip()
        sub_clean = (subject or "").strip()
        b_clean = (body or "").strip()

        if not s_clean and not b_clean:
            return {"status": "error", "message": "Please provide a source email address or email body."}

        parts = []
        if s_clean:
            parts.append(f"Sender: {s_clean}")
        if sub_clean:
            parts.append(f"Subject: {sub_clean}")
        if b_clean:
            parts.append(f"Email Body: {b_clean}")
        email_full = "\n".join(parts)

        dns_intel = check_email_domain_dns(s_clean) if s_clean else None
        source_intel = analyze_email_source(s_clean or email_full) if s_clean else None
        embedded_intel = extract_and_scan_embedded_urls(email_full)

        c_type = "Source Email & Body Check" if b_clean else "Source Email Check"
        result = analyze_threat(
            content_type=c_type,
            text_data=email_full,
            extra_intel={
                "sender_dns_forensics": dns_intel,
                "source_email_forensics": source_intel,
                "embedded_urls_intel": embedded_intel,
            },
        )
        return {"status": "success", "source_intel": source_intel, "data": result}
    except Exception as exc:
        return {"status": "error", "message": f"Email scan failed: {exc}"}


@app.post("/api/scan/message")
async def scan_message(message: str = Form(...)):
    try:
        msg_clean = (message or "").strip()
        if not msg_clean:
            return {"status": "error", "message": "Message text cannot be empty."}
        embedded_intel = extract_and_scan_embedded_urls(msg_clean)
        result = analyze_threat(
            content_type="SMS / Social Media Message",
            text_data=msg_clean,
            extra_intel={"embedded_urls_intel": embedded_intel},
        )
        return {"status": "success", "data": result}
    except Exception as exc:
        return {"status": "error", "message": f"Message scan failed: {exc}"}


@app.post("/api/scan/document")
async def scan_document(file: UploadFile = File(...)):
    try:
        file_bytes = await file.read()
        if not file_bytes:
            return {"status": "error", "message": "Uploaded document is empty."}
        extracted_text = extract_text_from_document(file_bytes, file.filename or "")
        embedded_intel = extract_and_scan_embedded_urls(extracted_text[:5000])
        result = analyze_threat(
            content_type="Suspicious Document",
            text_data=extracted_text[:5000],
            extra_intel={"embedded_urls_intel": embedded_intel},
        )
        return {"status": "success", "data": result}
    except Exception as exc:
        return {"status": "error", "message": f"Document scan failed: {exc}"}


@app.post("/api/scan/image")
async def scan_image(file: UploadFile = File(...)):
    try:
        file_bytes = await file.read()
        if not file_bytes:
            return {"status": "error", "message": "Uploaded image is empty."}
        result = analyze_threat(
            content_type="Screenshot / Fake Receipt Image",
            image_bytes=file_bytes,
        )
        return {"status": "success", "data": result}
    except Exception as exc:
        return {"status": "error", "message": f"Image scan failed: {exc}"}


if os.path.isdir("frontend"):
    app.mount("/", StaticFiles(directory="frontend", html=True), name="frontend")
else:
    app.mount("/", StaticFiles(directory=".", html=True), name="frontend")
