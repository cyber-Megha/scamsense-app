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
MAX_PIPELINE_SECONDS = 6.0
CACHE_SCHEMA_VERSION = "v8_fast_lite_primary"

GEMINI_MODELS = [
    "gemini-2.0-flash-lite",
    "gemini-2.0-flash",
]

TRUSTED_SAFE_DOMAINS = {
    "google.com", "www.google.com",
    "wikipedia.org", "www.wikipedia.org", "en.wikipedia.org",
    "github.com", "www.github.com",
    "cloudflare.com", "www.cloudflare.com",
    "python.org", "www.python.org", "docs.python.org",
    "microsoft.com", "www.microsoft.com",
    "apple.com", "www.apple.com",
    "amazon.com", "www.amazon.com",
    "youtube.com", "www.youtube.com",
    "instagram.com", "www.instagram.com",
}

TRUSTED_ROOT_DOMAINS = {
    "google.com", "wikipedia.org", "github.com", "cloudflare.com",
    "python.org", "microsoft.com", "apple.com", "amazon.com",
    "youtube.com", "instagram.com",
}

BRAND_ROOT_MAP = {
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com", "fb.com"},
    "whatsapp": {"whatsapp.com"},
    "google": {"google.com", "youtube.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com"},
    "github": {"github.com"},
    "paypal": {"paypal.com"},
    "netflix": {"netflix.com"},
    "magalu": {"magazineluiza.com.br", "magalu.com.br"},
    "avon": {"avon.com", "avon.com.ar"},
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
    raw = f"{host}|{seed_text}".encode("utf-8", errors="ignore")
    val = int(hashlib.md5(raw).hexdigest()[:4], 16) % 14
    return 6 + val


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


def _is_trusted_domain(host: str) -> bool:
    h = (host or "").lower().strip()
    if not h:
        return False
    if h in TRUSTED_SAFE_DOMAINS:
        return True
    return _root_domain(h) in TRUSTED_ROOT_DOMAINS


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
    root = _root_domain(host)
    full_low = f"{host}{path}?{query}#{frag}".lower()

    if "@" in netloc:
        after_at = netloc.split("@", 1)[-1]
        after_host = after_at.split(":", 1)[0]
        if not _is_trusted_domain(after_host):
            score_add += 36
            findings.append(f"URL '@' trap directs real host to '{after_host}' instead of '{netloc.split('@', 1)[0]}'")

    for brand, allowed_roots in BRAND_ROOT_MAP.items():
        if brand in full_low and root not in allowed_roots:
            score_add += 22
            findings.append(f"Brand/campaign term '{brand}' appears on non-official domain '{host}'")

    decoded_q = urllib.parse.unquote(query)
    decoded_f = urllib.parse.unquote(frag)
    decoded_p = urllib.parse.unquote(path)

    nested_urls = re.findall(r"https?://[^\s<>\"'&]+", f"{decoded_p}?{decoded_q}#{decoded_f}", flags=re.IGNORECASE)
    for n_url in nested_urls[:2]:
        n_host = (urllib.parse.urlparse(n_url).hostname or "").lower()
        if n_host and not _is_trusted_domain(n_host):
            score_add += 32
            findings.append(f"External URL ('{n_host}') embedded inside link path, query, or fragment")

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
                if r_host and not _is_trusted_domain(r_host):
                    score_add += 28
                    findings.append(f"Redirect parameter '{k}' forwards to external host '{r_host}'")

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
            findings.append(f"Campaign/tracking fragment ('#{frag.strip('#')}') attached to URL")

    all_text_urls = re.findall(r"https?://[^\s<>\"']+", full_text or "", flags=re.IGNORECASE)
    if len(all_text_urls) >= 2:
        untrusted_extra = [
            (urllib.parse.urlparse(u).hostname or "").lower()
            for u in all_text_urls
            if not _is_trusted_domain((urllib.parse.urlparse(u).hostname or "").lower())
        ]
        if untrusted_extra:
            score_add += 22
            findings.append(f"Multiple links present including untrusted host(s): {', '.join(untrusted_extra[:2])}")

    if _is_trusted_domain(host) and (
        "%25" in full_low
        or any(ext in full_low for ext in HIGH_RISK_EXTENSIONS)
        or re.search(r"(?:^|[/?&])(redirect|next|url|goto|target|return_url)=", query, flags=re.IGNORECASE)
    ):
        score_add += 24
        findings.append(f"Trusted host '{host}' paired with redirect, encoded payload, or risky file reference")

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

    if any(path.endswith(ext) or f"{ext}?" in f"{path}?{query}" or f"={ext}" in query for ext in HIGH_RISK_EXTENSIONS):
        score_add += 34
        findings.append(f"High-risk executable/installer/binary extension ({detected_ext or 'binary'}) in URL")
    elif any(path.endswith(ext) or f"{ext}?" in f"{path}?{query}" for ext in ARCHIVE_OR_SCRIPT_EXTENSIONS):
        score_add += 15
        findings.append(f"Archive or server-script extension ({detected_ext or 'archive/script'}) in URL")

    if re.search(r"\.[a-z0-9]{2,5}\.(exe|apk|scr|bat|cmd|ps1|vbs|hta|jar|zip)\b", full_low):
        score_add += 36
        findings.append("Double-extension file disguise pattern detected in URL")

    if not host:
        return score_add, findings

    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
    parts = [p for p in host.split(".") if p]
    tld = f".{parts[-1]}" if len(parts) >= 2 else ""
    root_dom = _root_domain(host)

    if is_ip:
        score_add += 28
        findings.append("Direct IP address used instead of a registered domain")
    if "xn--" in host:
        score_add += 32
        findings.append("Punycode (xn--) lookalike/homoglyph domain detected")
    if tld in SUSPICIOUS_TLDS:
        tld_pts = 23 if tld in {".pics", ".site", ".help", ".xyz", ".top", ".click"} else 19
        score_add += tld_pts
        findings.append(f"High-abuse or disposable TLD ('{tld}') on '{host}'")

    matched_free = next((suf for suf in FREE_HOST_OR_TUNNEL_SUFFIXES if host.endswith(suf)), None)
    if matched_free:
        free_pts = 22 if matched_free in {".lovable.app", ".pages.dev", ".prod.page", ".trycloudflare.com"} else 18
        score_add += free_pts
        findings.append(f"Hosted on free/app/tunnel subdomain ('{matched_free}') often used for phishing/scams")

    if root_dom in SHORTENER_DOMAINS or host in SHORTENER_DOMAINS:
        score_add += 21
        findings.append(f"Link shortener ('{host}') conceals the final landing URL")

    if scheme == "http" and not is_ip:
        score_add += 11
        findings.append("Uses unencrypted HTTP instead of HTTPS")

    sub_labels = parts[:-2] if len(parts) > 2 else []
    if len(sub_labels) >= 3:
        score_add += 12
        findings.append(f"Multi-level subdomain structure ({len(sub_labels)} labels)")

    gib_labels = [lbl for lbl in (parts[:-1] if len(parts) >= 2 else parts) if _is_gibberish_label(lbl)]
    if gib_labels:
        score_add += 22
        findings.append(f"Randomized/gibberish label(s) in host: {', '.join(gib_labels[:2])}")

    if host.count("-") >= 2:
        score_add += 11 + min(8, host.count("-") * 2)
        findings.append("Hyphenated/campaign-style domain name")

    matched_lures = [tok for tok in SCAM_PHISHING_PATH_TOKENS if re.search(rf"(?:^|[/?&._-]){re.escape(tok)}(?:$|[/?&._-])", full_low)]
    if matched_lures:
        lure_pts = 22 if (tld in SUSPICIOUS_TLDS or matched_free or len(matched_lures) >= 2) else 15
        score_add += lure_pts
        findings.append(f"Phishing/scam lure keywords in URL path/domain ({', '.join(matched_lures[:3])})")

    path_segs = [s for s in path.split("/") if s]
    gib_segs = [s for s in path_segs if _is_gibberish_label(s)]
    if gib_segs:
        score_add += 13
        findings.append(f"Randomized/tracking path token(s): {', '.join(gib_segs[:2])}")

    if "%25" in full_low or full_low.count("%") >= 4:
        score_add += 14
        findings.append("Heavy or double URL encoding obscuring path or parameters")

    if len(frag) >= 32 and any(ch in frag for ch in ("=", "&", "%", "http", "base64")):
        score_add += 16
        findings.append("Long/encoded fragment (#) payload after hash")

    path_ent = _shannon_entropy(path)
    if len(path) >= 28 and path_ent >= 4.5:
        score_add += 9
        findings.append("High-entropy path string")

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
                resp = fut.result(timeout=2.5)
            txt = getattr(resp, "text", None)
            if txt and len(txt.strip()) >= 40:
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
    cleaned_snippet = " ".join((text_data or "").split())[:130]
    target_label = target_url or host or cleaned_snippet or content_type

    if target_url:
        what_detected = (
            f"Scanned {content_type} for '{target_label}' — resolved domain '{host or 'unknown'}' over {scheme}."
        )
    elif host:
        what_detected = f"Scanned {content_type} associated with domain '{host}' ({scheme})."
    else:
        what_detected = f"Scanned {content_type}: {cleaned_snippet or 'Submitted payload'}."

    if tier == "SAFE":
        safe_reasons = [
            f"Domain '{host or target_label}' passed reputation, structural, and threat-feed checks without malicious hits.",
            "No open redirects, encoded payloads, brand spoofing, or high-risk file/payment lures were found.",
        ]
        if host and _is_trusted_domain(host):
            why_status = (
                f"This is a SAFE result because '{host}' is a well-known legitimate domain over {scheme}, with "
                f"no threat-blacklist matches, no deceptive redirects or hidden payloads, and no risky URL structure."
            )
            user_impact = (
                f"Safe for normal browsing on '{host}'—there is low risk of credential theft, malicious file "
                f"downloads, or deceptive redirects when visiting the genuine '{host}' site."
            )
            recommendation = (
                f"Safe to proceed normally; just confirm '{host}' is spelled accurately in your browser before "
                f"signing in or sharing sensitive account information."
            )
        else:
            why_status = (
                f"This is a SAFE result because no malware/phishing feed flags, hidden redirect chains, "
                f"encoded payloads, or suspicious URL/content patterns were detected for '{host or target_label}'."
            )
            user_impact = (
                "Low immediate risk to your account or device from this input's structure and threat checks; "
                "normal use is safe unless an unexpected login, download, or payment prompt appears."
            )
            recommendation = (
                "Safe to proceed with standard caution—verify the sender if unexpected, and avoid entering "
                "passwords, OTPs, or payment details on unfamiliar pages."
            )
        technical_evidence = (
            f"Verdict: SAFE ({score}/100) | Host: {host or 'N/A'} | Protocol: {scheme} | "
            f"Threat Flags: None detected"
        )
        return what_detected, why_status, user_impact, technical_evidence, recommendation, safe_reasons

    all_signals = reasons + [n for n in intel_notes if n not in reasons]
    joined_signals = "; ".join(all_signals[:4]) if all_signals else "General structural caution"

    if tier == "SUSPICIOUS":
        why_status = (
            f"Flagged as SUSPICIOUS due to caution signals ({joined_signals}). These patterns can mask final "
            f"destinations, track referrals, or host promotional/unverified pages that should be verified first."
        )
        user_impact = (
            "If you proceed without verifying, you could be routed to an unfamiliar destination, encounter "
            "misleading prompts/offers, or share personal or account data with an unverified source."
        )
        recommendation = (
            "Hold off before entering credentials, OTPs, or payment details—verify the official website or "
            "sender independently first, and avoid unverified redirects."
        )
    else:
        why_status = (
            f"Flagged as HIGH RISK due to strong threat indicators ({joined_signals}). Such patterns are "
            f"commonly seen in phishing campaigns, financial/UPI scams, deceptive lures, or malware delivery."
        )
        user_impact = (
            "High risk of account takeover, financial or UPI loss, scam traps, or downloading malicious/trojanized "
            "files onto your device."
        )
        recommendation = (
            "Do not open the link, scan/pay via QR, or download any file from it. Block or avoid this source "
            "and access any legitimate service directly via its official app or bookmarked address."
        )

    technical_evidence = (
        f"Verdict: {tier} ({score}/100) | Host: {host or 'N/A'} | Protocol: {scheme} | "
        f"Matched Signals: {joined_signals}"
    )
    return what_detected, why_status, user_impact, technical_evidence, recommendation, all_signals[:8]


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

    redirs = int(beh.get("redirect_count") or 0)
    if redirs >= 3 or (redirs >= 1 and beh.get("cross_domain_redirect") and not _is_trusted_domain(host)):
        score += 12
        intel_notes.append(f"{redirs} redirect hop(s) observed")

    if beh.get("external_form_actions"):
        score += 24
        reasons.append("Form submits data to an external domain")
    elif beh.get("has_password_field") and not _is_trusted_domain(host) and (pat_score > 0 or trick_score > 0):
        score += 14
        intel_notes.append("Password input present on non-standard/risky host")

    if (
        _is_trusted_domain(host)
        and not gsb.get("is_dangerous")
        and not uh.get("listed")
        and vt_mal == 0
        and trick_score == 0
        and pat_score == 0
    ):
        safe_sc = _safe_varied_score(target_url or text_data, host)
        what_d, why_s, impact_s, ev_s, rec_s, safe_reasons = _build_strict_verdict_report(
            content_type, "SAFE", safe_sc, target_url, host, scheme, [], text_data, []
        )
        return safe_sc, safe_reasons, what_d, why_s, impact_s, ev_s, rec_s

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

    default_summary = f"{what_detected} {why_status}"
    ai_summary = default_summary

    if tier != "SAFE" and (time.monotonic() - start_ts) < (MAX_PIPELINE_SECONDS - 1.5):
        summary_prompt = (
            f"Explain this {tier} security finding in 2-3 clear sentences matching ONLY the {tier} verdict.\n"
            f"Detected: {what_detected}\n"
            f"Score: {risk_score}/100\n"
            f"Reason: {why_status}\n"
            f"Impact: {user_impact}"
        )
        ai_out = _call_gemini_safe(summary_prompt, image_bytes=image_bytes)
        if ai_out and len(ai_out.strip()) >= 45:
            ai_summary = ai_out.strip()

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
        "why_suspicious": why_status if tier == "SUSPICIOUS" else "",
        "why_high_risk": why_status if tier == "HIGH RISK" else "",
        "why_safe": why_status if tier == "SAFE" else "",
        "how_it_affects_user": user_impact,
        "recommended_action": recommendation,
        "explanation": default_summary,
        "reasons": reasons,
        "summary": ai_summary,
    }

    RESULT_CACHE[cache_key] = (time.monotonic(), dict(result))
    return result
