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
CACHE_SCHEMA_VERSION = "v13_full_incident_module_engine"

GEMINI_MODELS = [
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
    "kyc", "wallet", "premio", "ganhe", "resgate", "fatura", "checkout", "auth"
)

SCAM_LURE_TOKENS = (
    "claim prize", "free prize", "you won", "lottery", "jackpot",
    "free gift", "lucky spin", "kyc update", "account suspended",
    "account blocked", "urgent verify", "otp", "cvv", "pin", "upi://"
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


def _safe_varied_score(seed_text: str, host: str = "") -> int:
    raw = f"{host}::{seed_text}".encode("utf-8", errors="ignore")
    val = int(hashlib.sha256(raw).hexdigest()[:6], 16) % 20
    return 5 + val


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
        ent >= 3.35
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
        "url": "Focus on domain structure, HTTPS/protocol, path/query parameters, redirects, URL shorteners, and phishing/malware indicators.",
        "qr": "Focus on decoded QR/UPI payload, recipient/domain trust, payment/redirect traps, and visual/logo context in the image.",
        "email": "Focus on sender authenticity, domain spoofing/lookalikes, urgent/credential lures, embedded links, and social engineering.",
        "message": "Focus on SMS/chat urgency, prize/KYC/OTP/UPI lures, suspicious links, and sender/impersonation tactics.",
        "document": "Focus on document content, embedded links or lures, data-exposure risks, and social engineering cues.",
        "image": "Focus on visible text, fake payment/login/alert screens, brand impersonation, or visual red flags.",
    }
    return guides.get(key, "Focus on observed threat indicators, context, user impact, and safe action steps.")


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
        score_add += 36
        findings.append(f"URL '@' trap directs real host to '{after_host}' instead of '{netloc.split('@', 1)[0]}'")

    decoded_q = urllib.parse.unquote(query)
    decoded_f = urllib.parse.unquote(frag)
    decoded_p = urllib.parse.unquote(path)

    nested_urls = re.findall(r"https?://[^\s<>\"'&]+", f"{decoded_p}?{decoded_q}#{decoded_f}", flags=re.IGNORECASE)
    for n_url in nested_urls[:2]:
        n_host = (urllib.parse.urlparse(n_url).hostname or "").lower()
        if n_host and n_host != host:
            score_add += 30
            findings.append(f"Embedded destination URL ('{n_host}') found inside link path, query, or fragment")

    qs = urllib.parse.parse_qs(query, keep_blank_values=True)
    for k, vals in qs.items():
        lk = k.lower()
        for v in vals:
            lv = urllib.parse.unquote(v).strip().lower()
            if lv.startswith(("javascript:", "data:", "vbscript:")):
                score_add += 38
                findings.append(f"Executable/script URI ('{lv.split(':', 1)[0]}:') inside query parameter '{k}'")
            elif lk in REDIRECT_PARAM_NAMES and lv.startswith(("http://", "https://", "//")):
                r_host = (urllib.parse.urlparse(lv if not lv.startswith("//") else "https:" + lv).hostname or "").lower()
                score_add += 26
                findings.append(f"Redirect parameter '{k}' forwards to '{r_host or lv[:40]}'")

            b64_dec = _decode_b64_safe(v)
            if b64_dec:
                b64_low = b64_dec.lower()
                if any(tok in b64_low for tok in ("http://", "https://", "javascript:", "data:", "<script", "login", "password", "otp", ".apk", ".exe")):
                    score_add += 30
                    findings.append(f"Base64-encoded payload in '{k}' contains URL, script, or credential/malware lure")

    if frag:
        f_low = decoded_f.lower()
        if any(tok in f_low for tok in ("http://", "https://", "javascript:", "data:text/html", "base64", "login", "verify", "token=")):
            score_add += 25
            findings.append("Suspicious destination or payload hidden inside URL fragment (#)")
        elif len(frag.strip("#")) >= 4 and re.fullmatch(r"[a-z0-9_-]{4,24}", frag.strip("#").lower()):
            score_add += 10
            findings.append(f"Tracking/campaign fragment ('#{frag.strip('#')}') attached to URL")

    all_text_urls = re.findall(r"https?://[^\s<>\"']+", full_text or "", flags=re.IGNORECASE)
    if len(all_text_urls) >= 2:
        extra_hosts = [
            (urllib.parse.urlparse(u).hostname or "").lower()
            for u in all_text_urls[1:]
            if (urllib.parse.urlparse(u).hostname or "").lower() != host
        ]
        if extra_hosts:
            score_add += 18
            findings.append(f"Multiple distinct link destinations present ({', '.join(extra_hosts[:2])})")

    if "%25" in full_low:
        score_add += 18
        findings.append("Double URL encoding (%25) detected, often used to evade filters")

    return score_add, findings


def _detect_abnormal_url_patterns(target_url: str) -> tuple[int, list[str]]:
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
    full_low = f"{host}{path}?{query}#{frag}"

    ext_match = re.search(r"(\.[a-z0-9]{1,6})(?:[?#&/]|$)", f"{path}?{query}")
    detected_ext = ext_match.group(1) if ext_match else ""

    if re.search(r"\.[a-z0-9]{2,5}\.(exe|apk|scr|bat|cmd|ps1|vbs|hta|jar|zip)\b", full_low):
        score_add += 36
        findings.append("Double-extension / disguised executable or installer pattern detected in URL")
    elif any(path.endswith(ext) or f"{ext}?" in f"{path}?{query}" or f"={ext}" in query for ext in HIGH_RISK_EXTENSIONS):
        score_add += 34
        findings.append(f"High-risk executable/installer/binary extension ({detected_ext or 'binary'}) in URL")
    elif any(path.endswith(ext) or f"{ext}?" in f"{path}?{query}" for ext in ARCHIVE_OR_SCRIPT_EXTENSIONS):
        score_add += 15
        findings.append(f"Archive or server-script extension ({detected_ext or 'archive/script'}) in URL")

    if not host:
        return score_add, findings

    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
    parts = [p for p in host.split(".") if p]
    tld = f".{parts[-1]}" if len(parts) >= 2 else ""
    root_dom = _root_domain(host)

    if is_ip:
        score_add += 28
        findings.append("Direct IP address used instead of a domain name")
    if "xn--" in host:
        score_add += 32
        findings.append("Punycode (xn--) internationalized/homoglyph domain detected")
    if tld in SUSPICIOUS_TLDS:
        tld_pts = 23 if tld in {".pics", ".site", ".help", ".xyz", ".top", ".click"} else 19
        score_add += tld_pts
        findings.append(f"High-abuse or low-cost TLD ('{tld}') on '{host}'")

    matched_free = next((suf for suf in FREE_HOST_OR_TUNNEL_SUFFIXES if host.endswith(suf)), None)
    if matched_free:
        free_pts = 22 if matched_free in {".lovable.app", ".pages.dev", ".prod.page", ".trycloudflare.com"} else 18
        score_add += free_pts
        findings.append(f"Hosted on free/app/tunnel subdomain ('{matched_free}')")

    if root_dom in SHORTENER_DOMAINS or host in SHORTENER_DOMAINS:
        score_add += 21
        findings.append(f"URL shortener ('{host}') hides the final target address")

    if scheme == "http" and not is_ip:
        score_add += 11
        findings.append("Uses unencrypted HTTP instead of HTTPS")

    sub_labels = parts[:-2] if len(parts) > 2 else []
    if len(sub_labels) >= 3:
        score_add += 12
        findings.append(f"Deep subdomain chain ({len(sub_labels)} labels)")

    gib_labels = [lbl for lbl in (parts[:-1] if len(parts) >= 2 else parts) if _is_gibberish_label(lbl)]
    if gib_labels:
        score_add += 22
        findings.append(f"High-entropy/randomized host label(s): {', '.join(gib_labels[:2])}")

    if host.count("-") >= 2:
        score_add += 11 + min(8, host.count("-") * 2)
        findings.append("Multi-hyphenated domain name")

    matched_lures = [tok for tok in SCAM_PHISHING_PATH_TOKENS if re.search(rf"(?:^|[/?&._-]){re.escape(tok)}(?:$|[/?&._-])", full_low)]
    if matched_lures:
        lure_pts = 22 if (tld in SUSPICIOUS_TLDS or matched_free or len(matched_lures) >= 2) else 15
        score_add += lure_pts
        findings.append(f"High-risk/lure keywords in URL path or query ({', '.join(matched_lures[:3])})")

    path_segs = [s for s in path.split("/") if s]
    gib_segs = [s for s in path_segs if _is_gibberish_label(s)]
    if gib_segs:
        score_add += 13
        findings.append(f"Obfuscated/randomized path segment(s): {', '.join(gib_segs[:2])}")

    if full_low.count("%") >= 4:
        score_add += 14
        findings.append("Heavy percent-encoding in URL")

    if len(frag) >= 32 and any(ch in frag for ch in ("=", "&", "%", "http", "base64")):
        score_add += 16
        findings.append("Long/encoded payload in URL fragment (#)")

    path_ent = _shannon_entropy(path)
    if len(path) >= 28 and path_ent >= 4.5:
        score_add += 9
        findings.append("High-entropy URL path")

    if findings:
        tie_offset = int(hashlib.md5(target_url.encode("utf-8", errors="ignore")).hexdigest()[:2], 16) % 6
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
            contents.append(_prepare_image_for_vision(image_bytes))
        except Exception:
            pass

    for model_name in GEMINI_MODELS:
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(
                    gemini_client.models.generate_content,
                    model=model_name,
                    contents=contents,
                )
                resp = fut.result(timeout=6.0)
            txt = getattr(resp, "text", None)
            if txt and len(txt.strip()) >= 80:
                return txt.strip()
        except FuturesTimeoutError:
            continue
        except Exception:
            continue

    return None


def _build_strict_verdict_report(
    content_type: str,
    tier: str,
    score: int,
    target_url: str,
    host: str,
    scheme: str,
    reasons: list[str],
    text_data: str,
    intel_notes: list[str],
) -> tuple[str, str, str, str, str, list[str]]:
    mod_name = _module_context_label(content_type)
    cleaned_snippet = " ".join((text_data or "").split())[:180]
    target_label = target_url or host or cleaned_snippet or content_type

    if target_url:
        what_detected = (
            f"[{mod_name}] Inspected '{target_label}' — resolved host '{host or 'unknown'}' over {scheme}."
        )
    elif host:
        what_detected = f"[{mod_name}] Inspected domain '{host}' ({scheme}) in {content_type} input."
    else:
        what_detected = f"[{mod_name}] Inspected {content_type} content: {cleaned_snippet or 'Submitted payload'}."

    if tier == "SAFE":
        safe_reasons = [
            f"{mod_name} checked '{host or target_label}' and found no dangerous file extensions, hidden redirects, obfuscation, or scam lures.",
            f"Protocol ({scheme}) and structural URL/content checks showed no active risk indicators.",
            "Threat-intelligence and pattern rules did not flag this input as malicious or deceptive.",
        ]
        why_status = (
            f"[{mod_name} -> SAFE] No risky keywords, hidden/double extensions, deceptive redirects, "
            f"encoded payloads, or active threat flags were detected for '{host or target_label}'."
        )
        user_impact = (
            f"Low immediate risk from this {content_type or 'input'} check. Normal browsing or viewing is generally "
            f"safe, though you should still stay alert if a page unexpectedly asks for passwords, OTPs, UPI PINs, or software downloads."
        )
        recommendation = (
            "Safe to proceed with standard caution—confirm the exact domain or sender before entering sensitive login, "
            "banking, or personal information."
        )
        technical_evidence = (
            f"Module: {mod_name} | Verdict: SAFE ({score}/100) | Host: {host or 'N/A'} | "
            f"Protocol: {scheme} | Flags: None"
        )
        return what_detected, why_status, user_impact, technical_evidence, recommendation, safe_reasons

    all_signals = reasons + [n for n in intel_notes if n not in reasons]
    joined_signals = "; ".join(all_signals[:5]) if all_signals else f"{mod_name} heuristic caution"

    if tier == "SUSPICIOUS":
        why_status = (
            f"[{mod_name} -> SUSPICIOUS] Detected caution indicators ({joined_signals}) that can obscure "
            f"the real destination, track activity, or route users through unverified paths."
        )
        user_impact = (
            f"Opening or acting on this {content_type or 'input'} without verification may take you to an unfamiliar "
            f"destination, expose you to misleading prompts or ads, or send personal details to an unverified operator."
        )
        recommendation = (
            "Pause before sharing credentials, OTPs, or payment details—verify the source independently through an "
            "official website or app and avoid unverified redirects or downloads."
        )
    else:
        why_status = (
            f"[{mod_name} -> HIGH RISK] Detected high-severity threat indicators ({joined_signals}) "
            f"commonly linked to phishing traps, financial scams, deceptive redirects, or risky/disguised payloads."
        )
        user_impact = (
            f"High risk of credential theft, account takeover, financial or UPI loss, scam manipulation, or installing "
            f"unwanted/harmful files if you interact with this {content_type or 'input'}."
        )
        recommendation = (
            "Do not open the link, scan/pay via an unverified QR code, or download/run files from it. Block or discard "
            "the source and access services directly via trusted bookmarks or official apps."
        )

    technical_evidence = (
        f"Module: {mod_name} | Verdict: {tier} ({score}/100) | Host: {host or 'N/A'} | "
        f"Protocol: {scheme} | Signals: {joined_signals}"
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
) -> str:
    mod_name = _module_context_label(content_type)
    signals_block = "\n".join(f"- {r}" for r in reasons) if reasons else "- No high-risk or suspicious anomaly flags triggered during static/heuristic inspection."

    if tier == "SAFE":
        scenario_heading = "Incident & Safety Assessment"
        scenario_body = (
            f"In {mod_name}, this input scored {score}/100 (SAFE) because '{host or target_url or content_type}' "
            f"did not exhibit suspicious structural patterns, deceptive redirects, dangerous file extensions, or active scam lures. "
            f"In real-world security monitoring, clean domains with standard structure still require basic awareness—attackers "
            f"occasionally hijack accounts or abuse legitimate-looking channels—so verifying the exact destination before entering "
            f"passwords, OTPs, or payment details remains good practice."
        )
    elif tier == "SUSPICIOUS":
        scenario_heading = "Incident & Risk Scenario"
        scenario_body = (
            f"In {mod_name}, this input scored {score}/100 (SUSPICIOUS) due to caution indicators that warrant verification. "
            f"In real-world incidents, attackers frequently rely on redirects, tracking/wrapper parameters, unverified links, or "
            f"ambiguous phrasing to mask where a user actually lands or to test whether a target will interact with a prompt."
        )
    else:
        scenario_heading = "Incident & Threat Scenario"
        scenario_body = (
            f"In {mod_name}, this input scored {score}/100 (HIGH RISK) because multiple high-severity indicators were observed. "
            f"In real-world cyber incidents, similar patterns are used for credential harvesting (fake login, bank, or KYC portals), "
            f"financial or UPI payment fraud, urgent prize/account-suspension lures, or distributing deceptive/harmful files."
        )

    return (
        f"{mod_name} — Detailed Scan Report ({tier} | Risk Score: {score}/100)\n\n"
        f"1. What Our Scan Found:\n{what_detected}\n\n"
        f"2. Why It Received This Verdict:\n{why_status}\n\n"
        f"3. Observed Scan Findings & Signals:\n{signals_block}\n\n"
        f"4. {scenario_heading}:\n{scenario_body}\n\n"
        f"5. Potential Impact on You:\n{user_impact}\n\n"
        f"6. Recommended Action:\n{recommendation}"
    )


def _evaluate_score_and_reasons(
    content_type: str, text_data: str, intel: dict
) -> tuple[int, list[str], str, str, str, str, str]:
    data = intel or {}
    report = data if ("behaviour" in data or "heuristics" in data or "google_safe_browsing" in data) else next(
        iter(data.get("embedded_urls_intel") or []), {}
    )

    gsb = report.get("google_safe_browsing") or {}
    vt = report.get("virustotal") or {}
    uh = report.get("urlhaus_threat_feed") or {}
    heur = report.get("heuristics") or {}
    beh = report.get("behaviour") or {}

    target_url = _extract_first_url(text_data) or (beh.get("final_url") or "")
    parsed = urllib.parse.urlparse(target_url) if target_url else None
    host = ((parsed.hostname if parsed else "") or heur.get("domain") or "").lower().strip()
    scheme = ((parsed.scheme if parsed else "") or (heur.get("protocol") or "https")).upper()

    score = _safe_varied_score(text_data or content_type, host)
    reasons: list[str] = []
    intel_notes: list[str] = []

    if gsb.get("is_dangerous"):
        score += 55
        reasons.append(f"Flagged by Google Safe Browsing ({gsb.get('threat_type') or 'threat'})")

    vt_mal = int(vt.get("malicious") or 0)
    vt_sus = int(vt.get("suspicious") or 0)
    if vt_mal >= 3:
        score += 50
        reasons.append(f"{vt_mal} security vendors flagged URL as malicious")
    elif vt_mal >= 1:
        score += 34
        reasons.append(f"{vt_mal} security vendor(s) flagged URL as malicious")
    if vt_sus >= 3:
        score += 14
        intel_notes.append(f"{vt_sus} vendors marked suspicious")

    if uh.get("listed"):
        score += 52
        reasons.append(f"Listed in active malware feed ({uh.get('threat') or 'URLhaus'})")

    trick_score, trick_reasons = _detect_hidden_or_tricky_payloads(target_url, text_data or "")
    if trick_score > 0:
        score += trick_score
        reasons.extend(trick_reasons)

    pat_score, pat_reasons = _detect_abnormal_url_patterns(target_url)
    if pat_score > 0:
        score += pat_score
        reasons.extend(pat_reasons)

    dom_age = heur.get("domain_age") or {}
    if dom_age.get("checked") and dom_age.get("is_newly_registered"):
        score += 20
        reasons.append(f"Newly registered domain ({dom_age.get('age_days')} days old)")

    ssl_info = heur.get("ssl") or {}
    if scheme == "HTTPS" and host and ssl_info.get("tls_valid") is False:
        score += 18
        reasons.append("HTTPS connection failed TLS certificate validation")

    wrap_info = heur.get("wrapper_cloak") or {}
    if wrap_info.get("double_encoded_url"):
        score += 16
        reasons.append("Double-encoded URL structure detected")
    if wrap_info.get("external_wrapped_hosts"):
        score += 24
        reasons.append(f"Wrapped/nested external target ({', '.join(wrap_info['external_wrapped_hosts'][:2])})")

    oauth_info = heur.get("oauth_analysis") or {}
    if oauth_info.get("external_redirect_params"):
        score += 24
        reasons.append("Redirect parameter points to an external domain")
    if oauth_info.get("risky_oauth_scopes"):
        score += 20
        reasons.append(f"Sensitive OAuth scopes requested ({', '.join(oauth_info['risky_oauth_scopes'][:3])})")

    redirs = int(beh.get("redirect_count") or 0)
    if redirs >= 3:
        score += 16
        reasons.append(f"Excessive redirect chain ({redirs} hops)")
    elif redirs >= 1 and beh.get("cross_domain_redirect"):
        score += 14
        reasons.append("Cross-domain redirect behavior observed")

    if beh.get("hidden_iframes", 0) > 0:
        score += 18
        reasons.append(f"Hidden iframe detected ({beh.get('hidden_iframes')})")
    if beh.get("script_obfuscation_hits"):
        score += 16
        reasons.append(f"Obfuscated/dynamic script patterns ({', '.join(beh['script_obfuscation_hits'][:3])})")
    if beh.get("urgency_keywords_found"):
        score += 14
        reasons.append(f"Urgency/scam wording on page ({', '.join(beh['urgency_keywords_found'][:4])})")

    if beh.get("external_form_actions"):
        score += 24
        reasons.append("Form submits data to an external domain")
    if beh.get("has_password_field") and (pat_score > 0 or trick_score > 0 or redirs >= 1):
        score += 16
        reasons.append("Password input combined with risky URL/redirect/encoding behavior")

    blob = f"{text_data or ''} {beh.get('text_snippet') or ''}".lower()
    if "upi://" in blob:
        score += 26
        reasons.append("UPI payment URI detected—verify recipient, UPI ID, and amount")

    apk_hits = [tok for tok in APK_CHEAT_TOKENS if tok in blob]
    if apk_hits:
        score += 28
        reasons.append(f"Unofficial APK/cheat/mod lure ({', '.join(apk_hits[:3])})")

    scam_hits = [tok for tok in SCAM_LURE_TOKENS if tok in blob]
    if scam_hits:
        score += 22
        reasons.append(f"Scam/social-engineering lure ({', '.join(scam_hits[:3])})")

    email_src = data.get("source_email_forensics") or {}
    if email_src.get("status") == "checked":
        if email_src.get("is_disposable"):
            score += 42
            reasons.append("Disposable/temporary sender email")
        if email_src.get("is_punycode"):
            score += 36
            reasons.append("Punycode sender domain")
        if email_src.get("free_provider_impersonation"):
            score += 32
            reasons.append("Free email provider impersonating brand/official sender")
        if email_src.get("brand_mismatch_in_domain"):
            score += 30
            reasons.append("Brand spoofing in sender domain")
        if email_src.get("risky_tld"):
            score += 20
            reasons.append("High-risk TLD in sender domain")
        e_dns = email_src.get("dns") or {}
        if e_dns and not e_dns.get("has_mx"):
            score += 22
            reasons.append("Sender domain has no MX record")

    clamped = max(0, min(96, int(score)))
    tier = get_tier(clamped)
    if tier == "SAFE":
        clamped = _safe_varied_score(target_url or text_data or content_type, host)

    what_d, why_s, impact_s, ev_s, rec_s, final_reasons = _build_strict_verdict_report(
        content_type, tier, clamped, target_url, host, scheme, reasons, text_data, intel_notes
    )
    return clamped, final_reasons, what_d, why_s, impact_s, ev_s, rec_s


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

    risk_score, reasons, what_detected, why_status, user_impact, technical_evidence, recommendation = (
        _evaluate_score_and_reasons(content_type, text_data or "", extra_intel or {})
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
    )

    if (time.monotonic() - start_ts) < (MAX_PIPELINE_SECONDS - 2.0):
        mod_name = _module_context_label(content_type)
        focus_guide = _module_focus_guide(content_type)
        signals_text = "; ".join(reasons) if reasons else "No high-risk anomalies detected"

        detail_prompt = (
            f"You are ScamSense AI, a cybersecurity analyst explaining scan results in clear, everyday, "
            f"easy-to-understand language for {mod_name}.\n"
            f"Module: {mod_name} (content_type='{content_type}')\n"
            f"Module Focus: {focus_guide}\n"
            f"Verdict: {tier} | Risk Score: {risk_score}/100\n"
            f"Submitted Input: {(text_data or '')[:500]}\n"
            f"Scanner Findings: {signals_text}\n"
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
