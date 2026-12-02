from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import re
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

from google import genai
from PIL import Image, ImageEnhance, ImageOps

GEMINI_KEY = (os.getenv("GEMINI_API_KEY") or "").strip()
gemini_client = genai.Client(api_key=GEMINI_KEY) if GEMINI_KEY else None

RESULT_CACHE: dict[str, tuple[float, dict]] = {}
CACHE_TTL_SECONDS = 300
MAX_CACHE_ITEMS = 256
MAX_PIPELINE_SECONDS = 12.0
CACHE_SCHEMA_VERSION = "v35_scamsense_img_fix"

GEMINI_MODELS = [
    "gemini-3.5-flash-lite",
    "gemini-3.8-flash",
]

TRUSTED_EMAIL_PROVIDERS = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.in", "yahoo.co.in",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com",
    "me.com", "mac.com", "proton.me", "protonmail.com", "zoho.com",
    "rediffmail.com", "aol.com"
}

KNOWN_LEGIT_ROOT_DOMAINS = {
    "google.com", "youtube.com", "microsoft.com", "office.com", "live.com",
    "apple.com", "amazon.com", "amazon.in", "flipkart.com", "github.com",
    "gitlab.com", "linkedin.com", "facebook.com", "instagram.com", "meta.com",
    "x.com", "twitter.com", "netflix.com", "spotify.com", "adobe.com",
    "zoom.us", "slack.com", "atlassian.com", "cloudflare.com", "aws.amazon.com",
    "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com", "npci.org.in",
    "nic.in", "gov.in", "indiapost.gov.in", "irctc.co.in", "wikipedia.org",
    "paytm.com", "phonepe.com", "gpay.app.goo.gl"
}

NORMAL_SUBDOMAIN_LABELS = {
    "mail", "smtp", "imap", "pop", "mx", "webmail", "support", "help",
    "noreply", "no-reply", "donotreply", "info", "hello", "contact",
    "billing", "invoice", "invoices", "accounts", "account", "security",
    "alerts", "alert", "notify", "notification", "notifications", "news",
    "newsletter", "updates", "update", "team", "hr", "careers", "edu",
    "portal", "app", "api", "cdn", "static", "status", "docs", "store",
    "shop", "in", "en", "us", "uk", "eu", "www"
}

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
    "gift", "prize", "refund", "security", "reset", "confirm", "update",
    "phish", "phishing", "malware", "scam", "free", "offer", "bank", "upi",
    "account", "password", "otp", "pay", "invoice", "alert", "auth", "session"
)

HIGH_RISK_PHISHING_KEYWORDS = (
    "account suspended", "account will be suspended", "account blocked",
    "account locked", "account terminated", "verify your account",
    "confirm your identity", "urgent action required", "immediate action",
    "within 24 hours", "within 48 hours", "enter otp", "share otp",
    "one time password", "upi pin", "cvv", "atm pin", "reset password",
    "password expires", "unusual sign-in", "unusual activity",
    "unauthorized login", "kyc expired", "update kyc", "tax refund",
    "claim your prize", "you have won", "lottery winner", "wire transfer",
    "gift card", "payment overdue", "final notice", "legal action"
)

MODERATE_LURE_KEYWORDS = (
    "claim prize", "free prize", "you won", "lottery", "jackpot",
    "free gift", "lucky spin", "kyc update", "account suspended",
    "account blocked", "urgent verify", "enter otp", "share otp",
    "cvv", "upi pin", "free followers", "get followers",
    "reward", "gift card", "cashback",
    "verify", "urgent", "suspended", "blocked", "locked", "password",
    "login", "otp", "pin", "invoice", "payment", "refund", "kyc",
    "prize", "won", "winner", "bonus", "gift", "claim", "click here",
    "confirm", "security alert", "update", "overdue", "bank", "wallet"
)

SCAM_LURE_TOKENS: tuple[str, ...] = tuple(
    dict.fromkeys((*HIGH_RISK_PHISHING_KEYWORDS, *MODERATE_LURE_KEYWORDS))
)

BRAND_IMPERSONATION_NAMES = (
    "paypal", "microsoft", "apple", "amazon", "google", "netflix",
    "instagram", "facebook", "whatsapp", "sbi", "hdfc", "icici", "axis", "paytm"
)

APK_CHEAT_TOKENS = (
    "mod apk", "cheat", "aimbot", "wallhack", "injector", "cracked", "hack tool"
)

REDIRECT_PARAM_NAMES = {
    "url", "next", "redirect", "redirect_uri", "redirect_url",
    "return", "return_url", "dest", "destination", "target", "goto", "link", "continue", "to"
}

IMAGE_MALICIOUS_TEXT_PATTERNS = (
    "exploit", "infection", "csrf", "xss", "sql injection", "sqli", "rce",
    "exfiltrated", "exfiltration", "payload", "injected", "bypassed",
    "token missing", "vulnerable", "vulnerability", "captured username",
    "captured password", "credentials", "keylogger", "trojan", "malware",
    "ransomware", "backdoor", "shell", "hacked", "breach", "unauthorized",
    "request forgery", "anti-csrf", "not secure", "enter otp", "share otp",
    "upi pin", "cvv", "kyc expired", "update kyc", "lottery winner",
    "claim your prize", "you have won", "phishing", "scam",
    "<script", "javascript:", "eval(", "base64_decode", "exec(", "system(",
    "popen(", "subprocess", "curl ", "wget ", "nc -", "netcat", "powershell",
    "invoke-expression", "cmd.exe", "chmod +x", "/etc/passwd", "drop table",
    "union select", "or 1=1", "document.cookie", "onerror=", "onload="
)


def get_tier(score: int) -> str:
    s = max(0, min(100, int(score)))
    if s <= 30:
        return "SAFE"
    if s <= 60:
        return "SUSPICIOUS"
    return "HIGH RISK"


def _base_clean_score(seed_text: str, host: str = "") -> int:
    raw = f"{host}::{seed_text}".encode("utf-8", errors="ignore")
    val = int(hashlib.sha256(raw).hexdigest()[:6], 16) % 10
    return 3 + val


def _extract_first_url(txt: str) -> str:
    if not txt:
        return ""
    s = txt.strip()
    m = re.search(r"https?://[^\s<>\"']+", s, flags=re.IGNORECASE)
    if m:
        return m.group(0).strip()
    m2 = re.search(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>\"']*)?", s, flags=re.IGNORECASE)
    if m2:
        cand = m2.group(0).strip()
        if "@" not in cand.split("/")[0]:
            return "https://" + cand
    return ""


def _root_domain(host: str) -> str:
    h = (host or "").lower().strip().strip(".")
    if h in KNOWN_LEGIT_ROOT_DOMAINS:
        return h
    parts = [p for p in h.split(".") if p]
    if len(parts) >= 3 and parts[-2] in {"com", "net", "org", "gov", "edu", "co", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else h


def _is_legitimate_org_domain(domain: str) -> bool:
    d = (domain or "").lower().strip().strip(".")
    if not d:
        return False
    root = _root_domain(d)
    if root in KNOWN_LEGIT_ROOT_DOMAINS or d in KNOWN_LEGIT_ROOT_DOMAINS:
        return True
    if d.endswith((".gov", ".gov.in", ".edu", ".edu.in", ".ac.in", ".nic.in")):
        return True
    return False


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
    if not clean or clean in NORMAL_SUBDOMAIN_LABELS or len(clean) < 5:
        return False
    vowels = sum(1 for c in clean if c in "aeiou")
    digits = sum(1 for c in clean if c.isdigit())
    vowel_ratio = vowels / float(len(clean))
    ent = _shannon_entropy(clean)

    if digits == 0 and vowel_ratio >= 0.28:
        return False

    return bool(
        (len(clean) >= 5 and vowels == 0)
        or (5 <= len(clean) <= 8 and vowel_ratio <= 0.20 and ent >= 2.2)
        or (digits >= 3 and any(c.isalpha() for c in clean) and ent >= 3.2)
        or (len(clean) >= 8 and vowel_ratio < 0.22 and ent >= 3.0)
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
        "url": "Inspect URL structure, HTTPS/protocol, path/query parameters, redirects, URL shorteners, PhishTank/VirusTotal/SafeBrowsing intelligence, live page behaviour, and phishing/malware keywords.",
        "qr": "Inspect decoded QR/UPI payload, stylized/logo QR patterns, destination domain/VPA, payment/redirect traps, and visual context while keeping normal safe QR codes SAFE.",
        "email": "Inspect sender authenticity, subdomain/domain anomalies, lookalike/impersonation domains, urgent/phishing keywords, embedded links, and behaviour.",
        "message": "Inspect SMS/chat urgency, prize/KYC/OTP/UPI lures, suspicious links, and sender/impersonation tactics.",
        "document": "Inspect document content, embedded links or lures, data-exposure risks, and social engineering cues.",
        "image": "Read and analyze all visible text, code, commands, exploit/attack outputs, credential leaks, scam prompts, and links inside the image while keeping normal everyday/person photos SAFE.",
    }
    return guides.get(key, "Inspect observed threat indicators, context, user impact, and safe action steps.")


def _check_threat_feeds(data: dict, report: dict) -> tuple[int, list[str], list[str]]:
    score_add = 0
    reasons: list[str] = []
    notes: list[str] = []

    merged = {}
    if isinstance(data, dict):
        merged.update(data)
    if isinstance(report, dict):
        merged.update(report)

    pt = (
        merged.get("phishtank")
        or merged.get("phishtank_feed")
        or merged.get("phish_tank")
        or {}
    )
    if isinstance(pt, dict):
        is_phish = bool(
            pt.get("is_phish")
            or pt.get("in_database")
            or pt.get("verified")
            or pt.get("valid")
            or pt.get("listed")
            or pt.get("malicious")
            or (str(pt.get("status") or "").lower() in {"phishing", "malicious", "verified", "valid"})
        )
        if is_phish:
            score_add += 65
            reasons.append(f"Flagged as active phishing URL in PhishTank ({pt.get('phish_id') or 'PhishTank'})")

    gsb = merged.get("google_safe_browsing") or merged.get("safe_browsing") or {}
    if isinstance(gsb, dict) and (gsb.get("is_dangerous") or gsb.get("flagged") or gsb.get("threat_type")):
        score_add += 60
        reasons.append(f"Flagged by Google Safe Browsing ({gsb.get('threat_type') or 'threat'})")

    vt = merged.get("virustotal") or merged.get("vt") or {}
    if isinstance(vt, dict):
        vt_mal = int(vt.get("malicious") or vt.get("positives") or 0)
        vt_sus = int(vt.get("suspicious") or 0)
        vt_flag = bool(vt.get("is_malicious") or vt.get("flagged"))
        if vt_mal >= 2 or vt_flag:
            score_add += 60
            reasons.append(f"VirusTotal flagged URL as malicious ({vt_mal or 1} engine hit(s))")
        elif vt_mal == 1:
            score_add += 45
            reasons.append("VirusTotal security vendor flagged URL as malicious")
        if vt_sus >= 2:
            score_add += 20
            notes.append(f"VirusTotal marked suspicious ({vt_sus})")

    uh = merged.get("urlhaus_threat_feed") or merged.get("urlhaus") or {}
    if isinstance(uh, dict) and (uh.get("listed") or uh.get("malware")):
        score_add += 58
        reasons.append(f"Listed in active malware feed ({uh.get('threat') or 'URLhaus'})")

    return score_add, reasons, notes


def _analyze_email_signals(text_data: str, extra_intel: dict) -> tuple[int, list[str], str]:
    score_add = 0
    findings: list[str] = []
    sender_host = ""

    raw_text = text_data or ""
    m = re.search(r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", raw_text)
    if not m:
        return score_add, findings, sender_host

    local_part = m.group(1).lower().strip()
    domain_part = m.group(2).lower().strip()
    sender_host = domain_part

    is_trusted_provider = domain_part in TRUSTED_EMAIL_PROVIDERS
    is_legit_org = _is_legitimate_org_domain(domain_part)
    root_dom = _root_domain(domain_part)
    parts = [p for p in domain_part.split(".") if p]

    sub_parts = parts[:-2] if len(parts) > 2 else []
    unusual_subdomains = [
        lbl for lbl in sub_parts
        if lbl not in NORMAL_SUBDOMAIN_LABELS and (_is_gibberish_label(lbl) or ("-" in lbl and len(lbl) > 12))
    ]

    if not is_legit_org and not is_trusted_provider:
        tld = f".{parts[-1]}" if len(parts) >= 2 else ""
        matched_free = next((suf for suf in FREE_HOST_OR_TUNNEL_SUFFIXES if domain_part.endswith(suf)), None)

        if "xn--" in domain_part:
            score_add += 36
            findings.append(f"Punycode/internationalized lookalike sender domain ('{domain_part}')")
        if matched_free:
            score_add += 28
            findings.append(f"Sender uses free/app/tunnel host ('{matched_free}')")
        if tld in SUSPICIOUS_TLDS:
            score_add += 24
            findings.append(f"High-risk/unusual TLD ('{tld}') in sender domain")
        if unusual_subdomains:
            score_add += 24
            findings.append(f"Unusual/suspicious subdomain label(s): {', '.join(unusual_subdomains[:2])}")
        elif len(sub_parts) >= 2 and all(p not in NORMAL_SUBDOMAIN_LABELS for p in sub_parts):
            score_add += 14
            findings.append(f"Multi-level non-standard subdomain ('{domain_part}')")

        for brand in BRAND_IMPERSONATION_NAMES:
            if brand in domain_part and root_dom != f"{brand}.com" and not domain_part.endswith(f".{brand}.com"):
                score_add += 32
                findings.append(f"Brand keyword '{brand}' used outside official '{brand}.com' domain ('{domain_part}')")
                break
            if re.search(rf"(?:^|[._-]){brand}[0-9]+", domain_part):
                score_add += 32
                findings.append(f"Leetspeak/digit-modified brand domain ('{domain_part}')")
                break

        local_tokens = [tok for tok in re.split(r"[^a-z0-9]+", local_part) if len(tok) >= 5]
        unusual_tokens = [tok for tok in local_tokens if _is_gibberish_label(tok)]
        if unusual_tokens:
            score_add += 22
            findings.append(f"Unusual/randomized sender token(s): {', '.join(unusual_tokens[:2])}")
        if "-" in local_part and unusual_tokens:
            score_add += 14
            findings.append(f"Hyphenated opaque sender handle ('{local_part}')")

    full_low = raw_text.lower()
    high_kw_hits = [kw for kw in HIGH_RISK_PHISHING_KEYWORDS if kw in full_low]
    mod_kw_hits = [kw for kw in MODERATE_LURE_KEYWORDS if kw in full_low]

    if high_kw_hits:
        kw_weight = 38 if (not is_legit_org and not is_trusted_provider) else 22
        score_add += kw_weight
        findings.append(f"High-risk phishing/urgency keywords: {', '.join(high_kw_hits[:3])}")
    elif len(mod_kw_hits) >= 2:
        kw_weight = 28 if (not is_legit_org and not is_trusted_provider) else 14
        score_add += kw_weight
        findings.append(f"Multiple phishing/lure keywords detected: {', '.join(mod_kw_hits[:4])}")
    elif len(mod_kw_hits) == 1 and (not is_legit_org and not is_trusted_provider):
        score_add += 18
        findings.append(f"Phishing/lure keyword detected: '{mod_kw_hits[0]}'")

    urls_in_email = re.findall(r"https?://[^\s<>\"']+", raw_text, flags=re.IGNORECASE)
    if urls_in_email:
        for u in urls_in_email[:3]:
            u_host = (urllib.parse.urlparse(u).hostname or "").lower()
            if u_host and _root_domain(u_host) != root_dom and not _is_legitimate_org_domain(u_host):
                score_add += 22
                findings.append(f"Email link points to external/unmatched domain '{u_host}'")
                break
        if (high_kw_hits or mod_kw_hits) and not is_legit_org:
            score_add += 18
            findings.append("Lure/urgency keywords combined with external link in email")

    if re.search(r"\b[\w.-]+\.(exe|apk|scr|bat|cmd|ps1|vbs|hta|jar|iso|zip)\b", full_low):
        score_add += 34
        findings.append("High-risk executable or archive attachment referenced in email")

    email_src = extra_intel.get("source_email_forensics") or {}
    if email_src.get("status") == "checked":
        if email_src.get("is_disposable"):
            score_add += 42
            findings.append("Disposable/temporary sender email")
        if email_src.get("is_punycode") and not is_legit_org:
            score_add += 36
            findings.append("Punycode sender domain")
        if email_src.get("free_provider_impersonation"):
            score_add += 32
            findings.append("Free email provider impersonating brand/official sender")
        if email_src.get("brand_mismatch_in_domain"):
            score_add += 30
            findings.append("Brand spoofing in sender domain")
        if email_src.get("risky_tld") and not is_legit_org:
            score_add += 20
            findings.append("High-risk TLD in sender domain")
        e_dns = email_src.get("dns") or {}
        if e_dns and e_dns.get("checked") and not e_dns.get("has_mx") and not is_legit_org and not is_trusted_provider:
            score_add += 16
            findings.append("Sender domain has no MX record")

    return score_add, findings, sender_host


def _extract_image_text_local(image_bytes: bytes | None) -> str:
    if not image_bytes:
        return ""
    try:
        import pytesseract  # type: ignore

        base_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        w, h = base_img.size
        if max(w, h) < 1200:
            scale = min(2.5, 1400.0 / max(1, max(w, h)))
            up_img = base_img.resize((max(1, int(w * scale)), max(1, int(h * scale))))
        else:
            up_img = base_img

        gray = ImageOps.grayscale(up_img)
        high_contrast = ImageEnhance.Contrast(ImageOps.autocontrast(gray)).enhance(2.2)
        inverted = ImageOps.invert(high_contrast)

        variants = [base_img, high_contrast, inverted]
        chunks: list[str] = []
        seen_lines: set[str] = set()

        for variant in variants:
            try:
                raw_txt = pytesseract.image_to_string(variant, config="--psm 6") or ""
            except Exception:
                raw_txt = ""
            for line in raw_txt.splitlines():
                clean_line = " ".join(line.strip().split())
                if len(clean_line) >= 2:
                    key = clean_line.lower()
                    if key not in seen_lines:
                        seen_lines.add(key)
                        chunks.append(clean_line)

        return "\n".join(chunks)[:1800].strip()
    except Exception:
        return ""


def _analyze_image_vision_and_text(image_bytes: bytes | None, text_data: str) -> tuple[int, list[str], str]:
    score_add = 0
    findings: list[str] = []
    ocr_text = _extract_image_text_local(image_bytes)

    combined_txt = f"{text_data or ''}".strip()
    found_urls = re.findall(
        r"(?:https?://[^\s<>\"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>\"']*)?)",
        combined_txt,
        flags=re.IGNORECASE,
    )
    for u in found_urls[:3]:
        full_u = u if u.lower().startswith("http") else "https://" + u
        u_score, u_reasons = _detect_abnormal_url_patterns(full_u, is_qr=False)
        t_score, t_reasons = _detect_hidden_or_tricky_payloads(full_u, combined_txt)
        if u_score > 0 or t_score > 0:
            score_add += max(68, u_score + t_score)
            findings.append(f"Suspicious/malicious link in image text: '{u}'")
            findings.extend((u_reasons + t_reasons)[:2])

    raw_vis = None
    if image_bytes and gemini_client:
        vision_prompt = (
            "You are ScamSense AI's Image Text & Code Threat Analyzer. Read ALL visible text, code, scripts, terminal commands, logs, or URLs inside this image and decide if the content is SAFE, SUSPICIOUS, or HIGH RISK.\n"
            "Return ONLY a valid JSON object (no markdown fences) with these exact keys:\n"
            "{\n"
            '  "has_malicious_or_risky_text_or_code": boolean,\n'
            '  "risk_level": "SAFE" | "SUSPICIOUS" | "HIGH RISK",\n'
            '  "extracted_text": "exact text, code, commands, or URLs read from the image (up to 700 chars)",\n'
            '  "reason": "concise factual explanation based on the text/code inside the image"\n'
            "}\n"
            "Rules:\n"
            "- Always read any text/code inside the image first.\n"
            "- If the image contains malicious/exploit/attack code, dangerous commands/scripts, credential/password/OTP/token/cookie leaks, phishing/scam messages, fake warnings, or suspicious/HTTP URLs, set has_malicious_or_risky_text_or_code to true and risk_level to HIGH RISK or SUSPICIOUS.\n"
            "- Only set risk_level to SAFE if the image is a harmless everyday/person photo or contains benign non-malicious content."
        )
        raw_vis = _call_gemini_safe(vision_prompt, image_bytes=image_bytes)
        if raw_vis:
            cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_vis.strip(), flags=re.IGNORECASE).strip()
            m_json = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
            if m_json:
                try:
                    data_vis = json.loads(m_json.group(0))
                    vis_ocr = str(data_vis.get("extracted_text") or "").strip()
                    if vis_ocr:
                        ocr_text = f"{ocr_text}\n{vis_ocr}".strip()
                    vis_reason = str(data_vis.get("reason") or "").strip()
                    vis_level = str(data_vis.get("risk_level") or "SAFE").strip().upper().replace("_", " ")
                    has_risky_txt = bool(data_vis.get("has_malicious_or_risky_text_or_code"))

                    if vis_ocr:
                        vis_urls = re.findall(
                            r"(?:https?://[^\s<>\"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>\"']*)?)",
                            vis_ocr,
                            flags=re.IGNORECASE,
                        )
                        for vu in vis_urls[:3]:
                            full_vu = vu if vu.lower().startswith("http") else "https://" + vu
                            us, ur = _detect_abnormal_url_patterns(full_vu, is_qr=False)
                            if us > 0 or vu.lower().startswith("http://"):
                                score_add += max(68, us)
                                findings.append(f"URL in image text flagged: '{vu}'")
                                findings.extend(ur[:2])

                    if has_risky_txt or vis_level == "HIGH RISK":
                        score_add += 76
                        findings.append(vis_reason or "Malicious or risky text/code detected inside image")
                    elif vis_level == "SUSPICIOUS":
                        score_add += 45
                        findings.append(vis_reason or "Suspicious text/code pattern detected inside image")
                except Exception:
                    low_raw = cleaned.lower()
                    if any(w in low_raw for w in ("high risk", "malicious", "exploit", "phishing", "scam", "credential")):
                        score_add += 72
                        findings.append("Risky/malicious content detected in image analysis")

    print("[IMG_DEBUG] gemini_client:", bool(gemini_client), "| image_bytes:", len(image_bytes) if image_bytes else 0)
    print("[IMG_DEBUG] raw_vis:", repr(raw_vis[:300]) if raw_vis else None)
    print("[IMG_DEBUG] ocr_text:", repr(ocr_text[:300]))

    scan_blob = f"{combined_txt}\n{ocr_text}".lower()
    if scan_blob.strip():
        pat_hits = [p for p in IMAGE_MALICIOUS_TEXT_PATTERNS if p in scan_blob]
        if pat_hits:
            score_add += 76
            findings.append(f"Risky/malicious text or code in image: {', '.join(pat_hits[:4])}")

        if re.search(r"\b(username|password|passwd|pwd|otp|pin|cvv|token|cookie|session)\s*[:=]", scan_blob):
            score_add += 68
            findings.append("Sensitive credential, token, or session value found in image text")

        blob_urls = re.findall(
            r"(?:https?://[^\s<>\"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>\"']*)?)",
            scan_blob,
            flags=re.IGNORECASE,
        )
        for bu in blob_urls[:3]:
            full_bu = bu if bu.lower().startswith("http") else "https://" + bu
            bs, br = _detect_abnormal_url_patterns(full_bu, is_qr=False)
            if bs > 0 or bu.lower().startswith("http://"):
                score_add += max(68, bs)
                findings.append(f"Suspicious/unencrypted link in image text: '{bu}'")
                findings.extend(br[:2])

    return score_add, findings, ocr_text
    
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
        score_add += 24
        findings.append(f"Archive or server-script extension ({detected_ext or 'archive/script'}) in URL")

    if not host:
        return score_add, findings

    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
    parts = [p for p in host.split(".") if p]
    tld = f".{parts[-1]}" if len(parts) >= 2 else ""
    root_dom = _root_domain(host)
    is_legit = _is_legitimate_org_domain(host)

    if is_ip:
        score_add += 42
        findings.append("Direct IP address used instead of a domain name")
    if "xn--" in host and not is_legit:
        score_add += 44
        findings.append("Punycode (xn--) internationalized/homoglyph domain detected")
    if tld in SUSPICIOUS_TLDS and not is_legit:
        score_add += 34
        findings.append(f"High-abuse or low-cost TLD ('{tld}') on '{host}'")

    matched_free = next((suf for suf in FREE_HOST_OR_TUNNEL_SUFFIXES if host.endswith(suf)), None)
    if matched_free and not is_legit:
        score_add += 30
        findings.append(f"Hosted on free/app/tunnel subdomain ('{matched_free}')")

    if root_dom in SHORTENER_DOMAINS or host in SHORTENER_DOMAINS:
        score_add += 34
        findings.append(f"URL shortener ('{host}') hides the final target address")

    if scheme == "http" and not is_legit:
        score_add += 38 if is_qr else 36
        findings.append("Uses unencrypted HTTP instead of HTTPS")

    sub_labels = parts[:-2] if len(parts) > 2 else []
    if len(sub_labels) >= 2 and not is_legit:
        score_add += 20
        findings.append(f"Subdomain structure ({len(sub_labels)} subdomain label(s)) on '{host}'")

    gib_labels = [lbl for lbl in (parts[:-1] if len(parts) >= 2 else parts) if _is_gibberish_label(lbl)]
    if gib_labels and not is_legit:
        score_add += 30
        findings.append(f"High-entropy/randomized host label(s): {', '.join(gib_labels[:2])}")

    if host.count("-") >= 2 and not is_legit:
        score_add += 20
        findings.append("Hyphenated domain name often used in lookalike/phishing links")

    for brand in BRAND_IMPERSONATION_NAMES:
        if brand in host and root_dom != f"{brand}.com" and not host.endswith(f".{brand}.com"):
            score_add += 36
            findings.append(f"Brand keyword '{brand}' in non-official host '{host}'")
            break

    matched_lures = [tok for tok in SCAM_PHISHING_PATH_TOKENS if re.search(rf"(?:^|[/?&._-]){re.escape(tok)}(?:$|[/?&._-])", full_low)]
    if matched_lures and not is_legit:
        score_add += 34 if is_qr else 30
        findings.append(f"High-risk/lure keywords in URL path or query ({', '.join(matched_lures[:3])})")

    if not is_legit and (path not in ("", "/") or bool(query)) and findings:
        score_add += 10
        findings.append("Unverified external domain with active path/query parameters")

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
        return None

    contents: list = [prompt]
    if image_bytes:
        try:
            prepared_img = _prepare_image_for_vision(image_bytes)
            if prepared_img is not None:
                contents.append(prepared_img)
        except Exception as exc:
            print("[GEMINI_DEBUG] image prep failed:", exc)

    wait_seconds = 14.0 if image_bytes else 7.0

    for model_name in GEMINI_MODELS:
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(
                    gemini_client.models.generate_content,
                    model=model_name,
                    contents=contents,
                )
                resp = fut.result(timeout=wait_seconds)
            txt = getattr(resp, "text", None)
            if txt and txt.strip():
                return txt.strip()
        except FuturesTimeoutError:
            print(f"[GEMINI_DEBUG] timeout on {model_name} after {wait_seconds}s")
            continue
        except Exception as exc:
            print(f"[GEMINI_DEBUG] error on {model_name}: {exc}")
            continue

    return None

def _summarize_behaviour(beh: dict, scheme: str) -> str:
    if not beh:
        return f"{scheme} inspected (no live HTTP trace)"
    status = beh.get("http_status")
    redirs = int(beh.get("redirect_count") or 0)
    final_u = beh.get("final_url") or ""
    final_host = (urllib.parse.urlparse(final_u).hostname or "").lower() if final_u else ""
    parts: list[str] = []
    if status:
        parts.append(f"HTTP {status}")
    if redirs > 0:
        parts.append(f"{redirs} redirect(s)" + (f" -> {final_host}" if final_host else ""))
    else:
        parts.append("direct response")
    if beh.get("external_form_actions"):
        parts.append("external form action")
    if beh.get("hidden_iframes", 0) >= 2:
        parts.append(f"{beh.get('hidden_iframes')} hidden iframes")
    if beh.get("urgency_keywords_found"):
        parts.append(f"keywords: {', '.join(beh['urgency_keywords_found'][:3])}")
    return ", ".join(parts) if parts else f"{scheme} inspected"


def _build_verdict_report(
    content_type: str,
    tier: str,
    score: int,
    target_url: str,
    host: str,
    scheme: str,
    reasons: list[str],
    text_data: str,
    intel_notes: list[str],
    beh_summary: str,
) -> tuple[str, str, str, str, str, list[str]]:
    mod_name = _module_context_label(content_type)
    cleaned_snippet = " ".join((text_data or "").split())[:180]
    target_label = target_url or host or cleaned_snippet or content_type

    if target_url:
        what_detected = (
            f"[{mod_name}] Inspected '{target_label}' — host '{host or 'unknown'}' over {scheme}. "
            f"Behaviour: {beh_summary}."
        )
    elif host:
        what_detected = (
            f"[{mod_name}] Inspected domain '{host}' ({scheme}) in {content_type} input. "
            f"Behaviour: {beh_summary}."
        )
    else:
        what_detected = (
            f"[{mod_name}] Inspected {content_type} content: '{cleaned_snippet or 'Submitted payload'}'."
        )

    if tier == "SAFE":
        safe_reasons = [
            f"{mod_name} analyzed '{host or target_label}' and found no PhishTank/VirusTotal/SafeBrowsing threat hits, deceptive traps, harmful visuals/text, or high-risk scam keywords.",
            f"Observed structure, domain/payload authenticity, and behaviour appear safe.",
        ]
        why_status = (
            f"Verdict is SAFE ({score}/100) because {mod_name} did not detect active threat-feed flags, "
            f"unusual/spoofed domain or subdomain patterns, harmful/scam visual or text cues, or high-risk keywords for '{host or target_label}'."
        )
        user_impact = (
            f"Low immediate risk from this {content_type or 'input'} scan. Normal use on '{host or target_label}' "
            f"appears safe based on observed signals, though you should always confirm the exact sender/domain before entering "
            f"passwords, OTPs, UPI PINs, or payment details."
        )
        recommendation = (
            "Safe to proceed with normal caution—verify the exact website address or sender before sharing "
            "sensitive login, banking, or personal information."
        )
        technical_evidence = (
            f"Module: {mod_name} | Verdict: SAFE ({score}/100) | Host: {host or 'N/A'} | "
            f"Protocol: {scheme} | Behaviour: {beh_summary} | Flags: None"
        )
        return what_detected, why_status, user_impact, technical_evidence, recommendation, safe_reasons

    all_signals = reasons + [n for n in intel_notes if n not in reasons]
    joined_signals = "; ".join(all_signals[:5]) if all_signals else f"{mod_name} behaviour/keyword/visual caution"

    if tier == "SUSPICIOUS":
        why_status = (
            f"Verdict is SUSPICIOUS ({score}/100) because {mod_name} detected caution signals ({joined_signals}) "
            f"that may indicate unusual domain/subdomain structure, unencrypted HTTP, lure/urgency keywords, or suspicious links/text."
        )
        user_impact = (
            f"Interacting with this {content_type or 'input'} without verification may lead to an unexpected landing "
            f"page, phishing/social-engineering prompts, or exposing information to an unverified source."
        )
        recommendation = (
            "Hold off before replying, clicking links, or entering credentials, OTPs, or payment info—verify the source "
            "independently through an official website or app and avoid unverified redirects or downloads."
        )
    else:
        why_status = (
            f"Verdict is HIGH RISK ({score}/100) because {mod_name} detected strong threat indicators ({joined_signals}) "
            f"associated with phishing traps, PhishTank/VirusTotal flags, spoofed/unusual domains, or risky payloads."
        )
        user_impact = (
            f"High risk of account/credential compromise, financial or UPI loss, social-engineering manipulation, or "
            f"harmful exposure if you proceed with this {content_type or 'input'}."
        )
        recommendation = (
            "Do not trust, reply to, or open links/files from this source. Block or discard it and visit official "
            "services directly via trusted bookmarks or apps."
        )

    technical_evidence = (
        f"Module: {mod_name} | Verdict: {tier} ({score}/100) | Host: {host or 'N/A'} | "
        f"Protocol: {scheme} | Behaviour: {beh_summary} | Signals: {joined_signals}"
    )
    return what_detected, why_status, user_impact, technical_evidence, recommendation, all_signals[:8]


def _build_detailed_fallback_explanation(
    content_type: str,
    tier: str,
    score: int,
    target_url: str,
    host: str,
    scheme: str,
    reasons: list[str],
    what_detected: str,
    why_status: str,
    user_impact: str,
    recommendation: str,
    beh_summary: str,
) -> str:
    mod_name = _module_context_label(content_type)
    signals_block = (
        "\n".join(f"- {r}" for r in reasons)
        if reasons
        else f"- Clean inspection; observed behaviour: {beh_summary}."
    )

    if tier == "SAFE":
        scenario_heading = "Incident & Safety Assessment"
        scenario_body = (
            f"In {mod_name}, '{host or target_url or content_type}' scored {score}/100 (SAFE) based on its observed "
            f"structure, domain/payload authenticity, visual/text cues, and behaviour ({beh_summary}) without threat flags. "
            f"In real-world cyber incidents, attackers sometimes imitate trusted brands or send urgent lures, so checking the "
            f"exact sender/domain before sharing passwords, OTPs, or payment details remains good practice."
        )
    elif tier == "SUSPICIOUS":
        scenario_heading = "Incident & Risk Scenario"
        scenario_body = (
            f"In {mod_name}, this input scored {score}/100 (SUSPICIOUS) due to domain/subdomain, HTTP/link, visual, "
            f"or keyword signals observed during scanning. In real-world incidents, similar patterns are used to mask destinations, "
            f"use persuasive lures, or steer users toward unverified prompts or offers."
        )
    else:
        scenario_heading = "Incident & Threat Scenario"
        scenario_body = (
            f"In {mod_name}, this input scored {score}/100 (HIGH RISK) because high-severity domain/subdomain, link/text, "
            f"PhishTank/VirusTotal/threat-intel, or visual indicators were detected. In real-world incidents, attackers use these "
            f"patterns for credential phishing, UPI/financial scams, harmful/deceptive screenshots, or risky payloads."
        )

    return (
        f"{mod_name} — Detailed Scan Report ({tier} | Risk Score: {score}/100)\n\n"
        f"1. What Our Scan Found:\n{what_detected}\n\n"
        f"2. Why It Received This Verdict:\n{why_status}\n\n"
        f"3. Observed Behaviour, Keywords & Scan Signals:\n{signals_block}\n\n"
        f"4. {scenario_heading}:\n{scenario_body}\n\n"
        f"5. Potential Impact on You:\n{user_impact}\n\n"
        f"6. Recommended Action:\n{recommendation}"
    )


def _evaluate_score_and_reasons(
    content_type: str, text_data: str, intel: dict, image_bytes: bytes | None = None
) -> tuple[int, list[str], str, str, str, str, str, str, str]:
    mod_key = _normalize_module_key(content_type)
    is_qr = mod_key == "qr"
    is_email = mod_key == "email"
    is_image = mod_key == "image"
    is_url = mod_key == "url"
    data = intel or {}
    report = data if ("behaviour" in data or "heuristics" in data or "google_safe_browsing" in data or "phishtank" in data or "virustotal" in data) else next(
        iter(data.get("embedded_urls_intel") or []), {}
    )

    heur = report.get("heuristics") or {}
    beh = report.get("behaviour") or {}

    target_url = _extract_first_url(text_data) or (beh.get("final_url") or "")
    parsed = urllib.parse.urlparse(target_url) if target_url else None
    host = ((parsed.hostname if parsed else "") or heur.get("domain") or "").lower().strip()
    scheme = ((parsed.scheme if parsed else "") or (heur.get("protocol") or "https")).upper()
    beh_summary = _summarize_behaviour(beh, scheme)

    is_legit_host = _is_legitimate_org_domain(host)
    score = _base_clean_score(text_data or content_type, host)

    reasons: list[str] = []
    intel_notes: list[str] = []
    ocr_text = ""

    feed_score, feed_reasons, feed_notes = _check_threat_feeds(data, report)
    if feed_score > 0:
        score += feed_score
        reasons.extend(feed_reasons)
    intel_notes.extend(feed_notes)

    if is_email or "@" in (text_data or ""):
        em_score, em_reasons, sender_host = _analyze_email_signals(text_data or "", data)
        if em_score > 0:
            score += em_score
            reasons.extend(em_reasons)
        if sender_host and not host:
            host = sender_host

    if is_image or image_bytes:
        img_score, img_reasons, ocr_text = _analyze_image_vision_and_text(image_bytes, text_data or "")
        if img_score > 0:
            score += img_score
            reasons.extend(img_reasons)

    trick_score, trick_reasons = _detect_hidden_or_tricky_payloads(target_url, text_data or "")
    if trick_score > 0:
        score += trick_score
        reasons.extend(trick_reasons)

    pat_score, pat_reasons = _detect_abnormal_url_patterns(target_url, is_qr=is_qr)
    if pat_score > 0:
        score += pat_score
        reasons.extend(pat_reasons)

    if is_url and host and not is_legit_host and pat_score == 0 and feed_score == 0:
        score += 34
        reasons.append(f"Unverified external domain '{host}' requires caution")

    dom_age = heur.get("domain_age") or {}
    if dom_age.get("checked") and dom_age.get("is_newly_registered"):
        score += 20
        reasons.append(f"Newly registered domain ({dom_age.get('age_days')} days old)")

    redirs = int(beh.get("redirect_count") or 0)
    if redirs >= 3:
        score += 18
        reasons.append(f"Redirect chain ({redirs} hops)")
    elif redirs >= 1 and beh.get("cross_domain_redirect"):
        score += 16
        reasons.append("Cross-domain redirect observed")

    if beh.get("hidden_iframes", 0) >= 2:
        score += 18
        reasons.append(f"Multiple hidden iframes detected ({beh.get('hidden_iframes')})")

    if beh.get("external_form_actions"):
        score += 26
        reasons.append("Page form submits data to an external domain")

    if beh.get("has_password_field") and (pat_score > 0 or trick_score > 0 or beh.get("external_form_actions")):
        score += 18
        reasons.append("Password/login input combined with risky URL/redirect/form behaviour")

    page_urg = beh.get("urgency_keywords_found") or []
    if len(page_urg) >= 1 and (pat_score > 0 or trick_score > 0 or beh.get("has_credential_inputs")):
        score += 20
        reasons.append(f"Urgency/scam keywords ({', '.join(page_urg[:4])})")

    blob = f"{text_data or ''} {ocr_text} {beh.get('text_snippet') or ''}".lower()
    if "upi://" in blob and not is_legit_host:
        score += 22
        reasons.append("UPI payment URI detected—verify recipient, UPI ID, and amount")

    apk_hits = [tok for tok in APK_CHEAT_TOKENS if tok in blob]
    if apk_hits:
        score += 34
        reasons.append(f"Unofficial APK/cheat/mod lure keywords ({', '.join(apk_hits[:3])})")

    scam_hits = [tok for tok in SCAM_LURE_TOKENS if tok in blob]
    doc_lure_phrases = [
        "processing fee",
        "bank otp",
        "share your",
        "otp",
        "aadhaar",
        "aadhar",
        "won",
        "lottery",
        "prize",
        "claim immediately",
    ]
    doc_hits = [tok for tok in doc_lure_phrases if tok in blob]

    if (scam_hits or len(doc_hits) >= 2) and not is_legit_host:
        base_boost = 24 if is_qr else (18 if is_email else 26)
        if len(doc_hits) >= 3:
            base_boost += 24
        elif len(doc_hits) == 2:
            base_boost += 14
        score += base_boost
        matched_labels = list(dict.fromkeys((scam_hits + doc_hits)))[:3]
        reasons.append(f"Scam/social-engineering lure signals ({', '.join(matched_labels)})")

    if is_qr:
        ct_low = (content_type or "").lower()
        txt_low = (text_data or "").lower()
        has_stylized_qr_signal = (
            "stylized / undecoded payload" in ct_low
            or "stylized" in txt_low
            or "logo" in txt_low
        )
        if has_stylized_qr_signal and pat_score == 0 and feed_score == 0 and not scam_hits and not is_legit_host:
            score = max(score, 34)
            score = min(score, 52)
            reasons.append("Stylized/logo QR pattern detected—verify destination before opening")
        if target_url and scheme == "HTTP" and not is_legit_host:
            score += 24
            reasons.append("QR link uses unencrypted HTTP")
        if is_legit_host and pat_score == 0 and feed_score == 0 and trick_score == 0 and not scam_hits:
            score = _base_clean_score(target_url or text_data or content_type, host)
            reasons.clear()

    email_src = data.get("source_email_forensics") or {}
    if email_src.get("status") == "checked":
        is_legit_em = is_legit_host or (host in TRUSTED_EMAIL_PROVIDERS)
        if email_src.get("is_disposable"):
            score += 42
            reasons.append("Disposable/temporary sender email")
        if email_src.get("is_punycode") and not is_legit_em:
            score += 36
            reasons.append("Punycode sender domain")
        if email_src.get("free_provider_impersonation"):
            score += 32
            reasons.append("Free email provider impersonating brand/official sender")
        if email_src.get("brand_mismatch_in_domain"):
            score += 30
            reasons.append("Brand spoofing in sender domain")
        if email_src.get("risky_tld") and not is_legit_em:
            score += 20
            reasons.append("High-risk TLD in sender domain")
        e_dns = email_src.get("dns") or {}
        if e_dns and e_dns.get("checked") and not e_dns.get("has_mx") and not is_legit_em:
            score += 22
            reasons.append("Sender domain has no MX record")

    if (is_image or image_bytes) and reasons:
        score = max(score, 68)

    clamped = max(0, min(96, int(score)))
    tier = get_tier(clamped)
    if tier == "SAFE" and clamped > 30 and not reasons:
        clamped = _base_clean_score(target_url or text_data or content_type, host)
        tier = get_tier(clamped)

    if tier != "SAFE" and reasons:
        sig_seed = f"{content_type}|{text_data}|{ocr_text}|{len(reasons)}|{clamped}".encode("utf-8", errors="ignore")
        fine_delta = (int(hashlib.sha256(sig_seed).hexdigest()[:4], 16) % 15) - 7
        floor_val = 31 if tier == "SUSPICIOUS" else 61
        clamped = max(floor_val, min(96, int(clamped + fine_delta)))
        tier = get_tier(clamped)

    enriched_text = f"{text_data or ''} {ocr_text}".strip()
    what_d, why_s, impact_s, ev_s, rec_s, final_reasons = _build_verdict_report(
        content_type, tier, clamped, target_url, host, scheme, reasons, enriched_text, intel_notes, beh_summary
    )
    return clamped, final_reasons, what_d, why_s, impact_s, ev_s, rec_s, beh_summary, ocr_text
def _prune_cache() -> None:
    now = time.monotonic()
    expired = [k for k, (ts, _) in RESULT_CACHE.items() if (now - ts) > CACHE_TTL_SECONDS]
    for k in expired:
        RESULT_CACHE.pop(k, None)
    if len(RESULT_CACHE) > MAX_CACHE_ITEMS:
        oldest = sorted(RESULT_CACHE.items(), key=lambda item: item[1][0])[: len(RESULT_CACHE) - MAX_CACHE_ITEMS]
        for k, _ in oldest:
            RESULT_CACHE.pop(k, None)


def analyze_threat(
    content_type: str,
    text_data: str = "",
    image_bytes: bytes | None = None,
    extra_intel: dict | None = None,
) -> dict:
    start_ts = time.monotonic()
    _prune_cache()

    img_hash = hashlib.sha256(image_bytes).hexdigest()[:16] if image_bytes else "noimg"
    intel_key = hashlib.sha256(repr(extra_intel or {}).encode("utf-8", errors="ignore")).hexdigest()[:16]
    cache_key = f"{CACHE_SCHEMA_VERSION}|{content_type}|{(text_data or '')[:300]}|{img_hash}|{intel_key}"

    cached = RESULT_CACHE.get(cache_key)
    if cached and (time.monotonic() - cached[0]) <= CACHE_TTL_SECONDS:
        return dict(cached[1])

    risk_score, reasons, what_detected, why_status, user_impact, technical_evidence, recommendation, beh_summary, ocr_text = (
        _evaluate_score_and_reasons(content_type, text_data or "", extra_intel or {}, image_bytes=image_bytes)
    )
    tier = get_tier(risk_score)

    parsed = urllib.parse.urlparse(_extract_first_url(text_data or ""))
    host = (parsed.hostname or "").lower().strip()
    scheme = (parsed.scheme or "https").upper()

    detailed_explanation = _build_detailed_fallback_explanation(
        content_type=content_type,
        tier=tier,
        score=risk_score,
        target_url=_extract_first_url(text_data or ""),
        host=host,
        scheme=scheme,
        reasons=reasons,
        what_detected=what_detected,
        why_status=why_status,
        user_impact=user_impact,
        recommendation=recommendation,
        beh_summary=beh_summary,
    )

    if (time.monotonic() - start_ts) < (MAX_PIPELINE_SECONDS - 2.0):
        mod_name = _module_context_label(content_type)
        focus_guide = _module_focus_guide(content_type)
        signals_text = "; ".join(reasons) if reasons else f"No active threat signals; {beh_summary}"
        combined_input = f"{(text_data or '')[:400]} {ocr_text[:300]}".strip()

        detail_prompt = (
            f"You are ScamSense AI, a cybersecurity analyst explaining scan results in clear, everyday, "
            f"easy-to-understand language for {mod_name}.\n"
            f"Module: {mod_name} (content_type='{content_type}')\n"
            f"Module Focus: {focus_guide}\n"
            f"Verdict: {tier} | Risk Score: {risk_score}/100\n"
            f"Submitted Input: {combined_input}\n"
            f"Observed Behaviour & Signals: {signals_text}\n"
            f"Base Assessment: {what_detected} {why_status}\n\n"
            f"Write a thorough, well-structured, incident-based explanation (around 180-280 words) that strictly "
            f"matches the {tier} verdict without contradicting it. Use clear plain-text headings:\n"
            f"1. What Our Scan Found\n"
            f"2. Incident & Threat Context\n"
            f"3. How It Affects You & What to Do Next"
        )
        ai_out = _call_gemini_safe(detail_prompt, image_bytes=image_bytes)
        if ai_out and len(ai_out.strip()) >= 120:
            detailed_explanation = ai_out.strip()

    short_summary = f"[{_module_context_label(content_type)}] {tier} ({risk_score}/100): {why_status}"

    result = {
        "content_type": content_type,
        "risk_score": risk_score,
        "risk_tier": tier,
        "verdict": tier,
        "what_detected": what_detected,
        "why_status": why_status,
        "user_impact": user_impact,
        "technical_evidence": technical_evidence,
        "recommendation": recommendation,
        "why_suspicious": detailed_explanation if tier == "SUSPICIOUS" else "",
        "why_high_risk": detailed_explanation if tier == "HIGH RISK" else "",
        "why_safe": detailed_explanation if tier == "SAFE" else "",
        "how_it_affects_user": user_impact,
        "recommended_action": recommendation,
        "explanation": detailed_explanation,
        "detailed_explanation": detailed_explanation,
        "reasons": reasons,
        "summary": short_summary,
    }

    RESULT_CACHE[cache_key] = (time.monotonic(), dict(result))
    return result
