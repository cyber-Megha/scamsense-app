from __future__ import annotations

import base64
import hashlib
import io
import math
import os
import re
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

from google import genai
from PIL import Image

GEMINI_KEY = (os.getenv("GEMINI_API_KEY") or "").strip()
gemini_client = genai.Client(api_key=GEMINI_KEY) if GEMINI_KEY else None

RESULT_CACHE: dict[str, tuple[float, dict]] = {}
CACHE_TTL_SECONDS = 300
MAX_CACHE_ITEMS = 256
MAX_PIPELINE_SECONDS = 12.0
CACHE_SCHEMA_VERSION = "v19_scamsense_varied_score_engine"

GEMINI_MODELS = [
    "gemini-2.5-flash",
    "gemini-2.0-flash",
    "gemini-2.0-flash-lite",
]

HIGH_RISK_EXTENSIONS = (
    ".apk", ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".scr", ".hta", ".jar", ".wsf", ".iso", ".img", ".dmg", ".cab", ".elf", ".sh"
)

ARCHIVE_OR_SCRIPT_EXTENSIONS = (
    ".zip", ".rar", ".7z", ".tar", ".gz", ".php", ".asp", ".aspx", ".jsp", ".cgi"
)

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".loan",
    ".work", ".date", ".racing", ".party", ".country", ".stream", ".download",
    ".rest", ".icu", ".buzz", ".monster", ".surf", ".cyou", ".sbs", ".cfd",
    ".quest", ".pics", ".site", ".help", ".online", ".shop", ".vip"
}

FREE_HOST_OR_TUNNEL_SUFFIXES = (
    ".pages.dev", ".workers.dev", ".trycloudflare.com", ".ngrok-free.app",
    ".ngrok.io", ".loca.lt", ".serveo.net", ".vercel.app", ".netlify.app",
    ".web.app", ".firebaseapp.com", ".github.io", ".glitch.me", ".repl.co",
    ".onrender.com", ".000webhostapp.com", ".weebly.com", ".wixsite.com",
    ".duckdns.org", ".lovable.app", ".prod.page"
)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "bl.ink", "rebrand.ly",
    "lnkd.in", "abre.ai", "ln.run"
}

SCAM_PHISHING_PATH_TOKENS = (
    "oferta", "ofertas", "sorteio", "boleto", "serasa", "atualiza", "atualizacao",
    "consulta", "login", "log-in", "signin", "sign-in", "verify", "verification",
    "kyc", "kyc-update", "update-kyc", "premio", "ganhe", "resgate", "fatura",
    "wallet", "wallet-connect", "claim", "claim-reward", "reward", "bonus",
    "gift", "prize", "refund", "security", "reset", "confirm", "update"
)

SCAM_LURE_TOKENS = (
    "claim prize", "free prize", "you won", "lottery", "jackpot",
    "free gift", "lucky spin", "kyc update", "account suspended",
    "account blocked", "urgent verify", "enter otp", "share otp",
    "cvv", "upi pin", "upi://", "free followers", "get followers",
    "instagram", "insta", "reward", "gift card", "cashback"
)

APK_CHEAT_TOKENS = (
    "mod apk", "cheat", "aimbot", "wallhack", "injector", "cracked", "hack tool"
)

REDIRECT_PARAM_NAMES = {
    "url", "next", "redirect", "redirect_uri", "redirect_url",
    "return", "return_url", "dest", "destination", "target", "goto", "link", "continue", "to"
}


def get_tier(score: int) -> str:
    s = max(0, min(100, int(score)))
    if s <= 30:
        return "SAFE"
    if s <= 60:
        return "SUSPICIOUS"
    return "HIGH RISK"


def _base_clean_score(seed_text: str, host: str = "") -> int:
    raw = f"{host}::{seed_text}".encode("utf-8", errors="ignore")
    val = int(hashlib.sha256(raw).hexdigest()[:6], 16) % 14
    return 4 + val


def _extract_first_url(txt: str) -> str:
    if not txt:
        return ""
    m = re.search(r"https?://[^\s<>\"']+", txt.strip(), flags=re.IGNORECASE)
    if m:
        return m.group(0).strip()
    m2 = re.search(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>\"']*)?", txt.strip(), flags=re.IGNORECASE)
    if m2:
        cand = m2.group(0).strip()
        if "@" not in cand.split("/")[0]:
            return "https://" + cand
    return ""


def _root_domain(host: str) -> str:
    parts = [p for p in (host or "").lower().strip().split(".") if p]
    if len(parts) >= 3 and parts[-2] in {"com", "net", "org", "gov", "edu", "co"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "").lower().strip()


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _is_gibberish_label(label: str) -> bool:
    clean = re.sub(r"[^a-z0-9]", "", (label or "").lower())
    if len(clean) < 8:
        return False
    vowels = sum(1 for c in clean if c in "aeiou")
    digits = sum(1 for c in clean if c.isdigit())
    ent = _shannon_entropy(clean)
    return bool(
        ent >= 3.45
        and (
            (digits >= 3 and any(c.isalpha() for c in clean))
            or ((vowels / len(clean)) < 0.18 and len(clean) >= 10)
        )
    )


def _decode_b64_safe(val: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9+/=_-]", "", val or "")
    if len(clean) < 12:
        return ""
    try:
        padded = clean + "=" * ((4 - len(clean) % 4) % 4)
        return base64.urlsafe_b64decode(padded).decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""


def _normalize_module_key(content_type: str) -> str:
    ct = (content_type or "").strip().lower()
    if "qr" in ct or "upi" in ct:
        return "qr"
    if "email" in ct:
        return "email"
    if "sms" in ct or "message" in ct or "chat" in ct:
        return "message"
    if "document" in ct or "pdf" in ct or "doc" in ct:
        return "document"
    if "image" in ct or "screenshot" in ct or "receipt" in ct:
        return "image"
    if "url" in ct or "link" in ct or "website" in ct:
        return "url"
    return "general"


def _module_context_label(content_type: str) -> str:
    key = _normalize_module_key(content_type)
    mapping = {
        "url": "URL Link Scanner",
        "qr": "QR Code & UPI Payload Inspector",
        "email": "Email Header & Content Analyzer",
        "message": "SMS / Chat Message Threat Detector",
        "document": "Document & Attachment Scanner",
        "image": "Image & Visual Threat Analyzer",
    }
    return mapping.get(key, f"{(content_type or 'Target').strip()} Scanner")


def _module_focus_guide(content_type: str) -> str:
    key = _normalize_module_key(content_type)
    guides = {
        "url": "Inspect URL structure, HTTPS/protocol, path/query parameters, redirects, URL shorteners, live page behaviour, and phishing/malware keywords.",
        "qr": "Inspect decoded QR/UPI payload, destination domain/VPA, payment/redirect traps, and visual/logo context in the image.",
        "email": "Inspect sender authenticity, domain spoofing/lookalikes, urgent/credential lures, embedded links, and social engineering.",
        "message": "Inspect SMS/chat urgency, prize/KYC/OTP/UPI lures, suspicious links, and sender/impersonation tactics.",
        "document": "Inspect document content, embedded links or lures, data-exposure risks, and social engineering cues.",
        "image": "Inspect visible text, fake payment/login/alert screens, brand impersonation, or visual red flags.",
    }
    return guides.get(key, "Inspect observed threat indicators, context, user impact, and safe action steps.")


def _detect_hidden_or_tricky_payloads(target_url: str, full_text: str) -> tuple[int, list[str]]:
    score_add = 0
    findings: list[str] = []
    if not target_url:
        return score_add, findings

    parsed = urllib.parse.urlparse(target_url)
    host = (parsed.hostname or "").lower().strip()
    netloc = (parsed.netloc or "").lower().strip()
    path = parsed.path or "/"
    query = parsed.query or ""
    frag = parsed.fragment or ""
    full_low = f"{host}{path}?{query}#{frag}".lower()

    if "@" in netloc:
        after_at = netloc.split("@", 1)[-1]
        after_host = after_at.split(":", 1)[0]
        score_add += 45
        findings.append(f"URL '@' trap directs real host to '{after_host}' instead of '{netloc.split('@', 1)[0]}'")

    decoded_q = urllib.parse.unquote(query)
    decoded_f = urllib.parse.unquote(frag)
    decoded_p = urllib.parse.unquote(path)

    nested_urls = re.findall(r"https?://[^\s<>\"'&]+", f"{decoded_p}?{decoded_q}#{decoded_f}", flags=re.IGNORECASE)
    for n_url in nested_urls[:2]:
        n_host = (urllib.parse.urlparse(n_url).hostname or "").lower()
        if n_host and n_host != host:
            score_add += 28
            findings.append(f"Embedded destination URL ('{n_host}') found inside link path, query, or fragment")

    qs = urllib.parse.parse_qs(query, keep_blank_values=True)
    for k, vals in qs.items():
        lk = k.lower()
        for v in vals:
            lv = urllib.parse.unquote(v).strip().lower()
            if lv.startswith(("javascript:", "data:", "vbscript:")):
                score_add += 45
                findings.append(f"Executable/script URI ('{lv.split(':', 1)[0]}:') inside query parameter '{k}'")
            elif lk in REDIRECT_PARAM_NAMES and lv.startswith(("http://", "https://", "//")):
                r_host = (urllib.parse.urlparse(lv if not lv.startswith("//") else "https:" + lv).hostname or "").lower()
                if r_host and r_host != host:
                    score_add += 24
                    findings.append(f"Redirect parameter '{k}' forwards to external host '{r_host}'")

            b64_dec = _decode_b64_safe(v)
            if b64_dec:
                b64_low = b64_dec.lower()
                if any(tok in b64_low for tok in ("javascript:", "data:", "<script", ".apk", ".exe", "login", "password", "otp")):
                    score_add += 30
                    findings.append(f"Base64-encoded payload in '{k}' contains script, credential, or executable lure")

    if frag:
        f_low = decoded_f.lower()
        if any(tok in f_low for tok in ("javascript:", "data:text/html", "base64", "token=")):
            score_add += 24
            findings.append("Suspicious script or encoded payload inside URL fragment (#)")

    if "%25" in full_low:
        score_add += 16
        findings.append("Double URL encoding (%25) detected, often used to evade filters")

    return score_add, findings


def _detect_abnormal_url_patterns(target_url: str, is_qr: bool = False) -> tuple[int, list[str]]:
    score_add = 0
    findings: list[str] = []
    if not target_url:
        return score_add, findings

    parsed = urllib.parse.urlparse(target_url)
    host = (parsed.hostname or "").lower().strip()
    scheme = (parsed.scheme or "https").lower()
    path = (parsed.path or "/").lower()
    query = (parsed.query or "").lower()
    frag = (parsed.fragment or "").lower()
    full_low = f"{host}{path}?{query}#{frag}".lower()

    ext_match = re.search(r"(\.[a-z0-9]{1,6})(?:[?#&/]|$)", f"{path}?{query}")
    detected_ext = ext_match.group(1) if ext_match else ""

    if re.search(r"\.[a-z0-9]{2,5}\.(exe|apk|scr|bat|cmd|ps1|vbs|hta|jar|zip)\b", full_low):
        score_add += 45
        findings.append("Double-extension / disguised executable or installer pattern detected in URL")
    elif any(path.endswith(ext) or f"{ext}?" in f"{path}?{query}" or f"={ext}" in query for ext in HIGH_RISK_EXTENSIONS):
        score_add += 42
        findings.append(f"High-risk executable/installer/binary extension ({detected_ext or 'binary'}) in URL")
    elif any(path.endswith(ext) or f"{ext}?" in f"{path}?{query}" for ext in ARCHIVE_OR_SCRIPT_EXTENSIONS):
        score_add += 18
        findings.append(f"Archive or server-script extension ({detected_ext or 'archive/script'}) in URL")

    if not host:
        return score_add, findings

    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
    parts = [p for p in host.split(".") if p]
    tld = f".{parts[-1]}" if len(parts) >= 2 else ""
    root_dom = _root_domain(host)

    if is_ip:
        score_add += 36
        findings.append("Direct IP address used instead of a domain name")
    if "xn--" in host:
        score_add += 40
        findings.append("Punycode (xn--) internationalized/homoglyph domain detected")
    if tld in SUSPICIOUS_TLDS:
        score_add += 24
        findings.append(f"High-abuse or low-cost TLD ('{tld}') on '{host}'")

    matched_free = next((suf for suf in FREE_HOST_OR_TUNNEL_SUFFIXES if host.endswith(suf)), None)
    if matched_free:
        score_add += 24
        findings.append(f"Hosted on free/app/tunnel subdomain ('{matched_free}')")

    if root_dom in SHORTENER_DOMAINS or host in SHORTENER_DOMAINS:
        score_add += 26
        findings.append(f"URL shortener ('{host}') hides the final target address")

    if scheme == "http" and not is_ip:
        score_add += 14 if is_qr else 10
        findings.append("Uses unencrypted HTTP instead of HTTPS")

    sub_labels = parts[:-2] if len(parts) > 2 else []
    if len(sub_labels) >= 3:
        score_add += 14
        findings.append(f"Deep subdomain chain ({len(sub_labels)} labels)")

    gib_labels = [lbl for lbl in (parts[:-1] if len(parts) >= 2 else parts) if _is_gibberish_label(lbl)]
    if gib_labels:
        score_add += 26
        findings.append(f"High-entropy/randomized host label(s): {', '.join(gib_labels[:2])}")

    if host.count("-") >= 2:
        score_add += 16
        findings.append("Hyphenated domain name often used in lookalike/phishing links")

    matched_lures = [tok for tok in SCAM_PHISHING_PATH_TOKENS if re.search(rf"(?:^|[/?&._-]){re.escape(tok)}(?:$|[/?&._-])", full_low)]
    if matched_lures:
        score_add += 32 if is_qr else 26
        findings.append(f"High-risk/lure keywords in URL path or query ({', '.join(matched_lures[:3])})")

    if findings:
        tie_offset = int(hashlib.md5(target_url.encode("utf-8", errors="ignore")).hexdigest()[:2], 16) % 5
        score_add += tie_offset

    return score_add, findings


def _prepare_image_for_vision(image_bytes: bytes) -> Image.Image:
    img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    max_dim = 640
    w, h = img.size
    if max(w, h) > max_dim:
        scale = max_dim / float(max(w, h))
        img = img.resize((max(1, int(w * scale)), max(1, int(h * scale))))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=75, optimize=True)
    buf.seek(0)
    return Image.open(buf)


def _call_gemini_safe(prompt: str, image_bytes: bytes | None = None) -> str | None:
    if not gemini_client:
        return
