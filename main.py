@app.post("/api/scan/qr")
async def scan_qr(file: UploadFile = File(...)):
    try:
        file_bytes = await file.read()
        if not file_bytes:
            return {"status": "error", "message": "Uploaded QR image is empty."}
        qr_payload = decode_qr_from_image(file_bytes)

        if not qr_payload:
            # Stylized/dot/logo QR fallback: analyze visually instead of hard failing
            fallback_res = analyze_threat(
                content_type="QR Code Image (Stylized / Undecoded Payload)",
                text_data=(
                    "Uploaded QR image could not be decoded by standard/dot QR passes "
                    "(common with artistic dot/gradient/logo QR codes). Inspect visual cues, "
                    "logo/branding, and blind-QR scan risk."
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
            url_intel = _safe_url_intel(payload_str, timeout_sec=6.0)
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
