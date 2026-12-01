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
MAX_PIPELINE_SECONDS = 7.0

GEMINI_MODELS = [
    "gemini-2.0-flash",
    "gemini-2.0-flash-lite",
]

TRUSTED_SAFE_DOMAINS = {
    "google.com",
    "www.google.com",
    "wikipedia.org",
    "www.wikipedia.org",
    "en.wikipedia.org",
    "github.com",
    "www.github.com",
    "cloudflare.com",
    "www.cloudflare.com",
    "python.org",
    "www.python.org",
    "docs.python.org",
    "microsoft.com",
    "www.microsoft.com",
    "apple.com",
    "www.apple.com",
    "amazon.com",
    "www.amazon.com",
    "youtube.com",
    "www.youtube.com",
    "instagram.com",
    "www.instagram.com",
}

TRUSTED_ROOT_DOMAINS = {
    "google.com",
    "wikipedia.org",
    "github.com",
    "cloudflare.com",
    "python.org",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "youtube.com",
    "instagram.com",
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
    "lnkd.in", "abre.ai"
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
    "return", "return_url", "dest", "destination", "target", "goto", "link", "continue"
}


def get_tier(score: int) -> str:
    s = max(0, min(100, int(score)))
    if s <= 30:
        return "SAFE"
    if s <= 60:
        return "SUSPICIOUS"
    return "HIGH RISK"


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
    if len(clean) < 7:
        return False
    vowels = sum(1 for c in clean if c in "aeiou")
    digits = sum(1 for c in clean if c.isdigit())
    ent = _shannon_entropy(clean)
    return bool(
        ent >= 3.1
        and (
            (digits >= 2 and any(c.isalpha() for c in clean))
            or ((vowels / len(clean)) < 0.22 and len(clean) >= 8)
            or len(clean) >= 11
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
            score_add += 56
            findings.append(f"URL '@' trap directs real host to '{after_host}' instead of misleading prefix")

    for brand, allowed_roots in BRAND_ROOT_MAP.items():
        if brand in full_low and root not in allowed_roots:
            score_add += 37
            findings.append(f"Brand/campaign term '{brand}' appears on non-official domain '{host}'")

    decoded_q = urllib.parse.unquote(query)
    decoded_f = urllib.parse.unquote(frag)
    decoded_p = urllib.parse.unquote(path)

    nested_urls = re.findall(r"https?://[^\s<>\"'&]+", f"{decoded_p}?{decoded_q}#{decoded_f}", flags=re.IGNORECASE)
    for n_url in nested_urls[:3]:
        n_host = (urllib.parse.urlparse(n_url).hostname or "").lower()
        if n_host and not _is_trusted_domain(n_host):
            score_add += 51
            findings.append(f"External/untrusted URL ('{n_host}') embedded inside link parameters/path/fragment")

    qs = urllib.parse.parse_qs(query, keep_blank_values=True)
    for k, vals in qs.items():
        lk = k.lower()
        for v in vals:
            lv = urllib.parse.unquote(v).strip().lower()
            if lv.startswith(("javascript:", "data:", "vbscript:")):
                score_add += 58
                findings.append(f"Executable/script URI ('{lv.split(':', 1)[0]}:') hidden in parameter '{k}'")
            elif lk in REDIRECT_PARAM_NAMES and lv.startswith(("http://", "https://", "//")):
                r_host = (urllib.parse.urlparse(lv if not lv.startswith("//") else "https:" + lv).hostname or "").lower()
                if r_host and not _is_trusted_domain(r_host):
                    score_add += 43
                    findings.append(f"Redirect parameter '{k}' points to external host '{r_host}'")

            b64_dec = _decode_b64_safe(v)
            if b64_dec:
                b64_low = b64_dec.lower()
                if any(tok in b64_low for tok in ("http://", "https://", "javascript:", "data:", "<script", "login", "password", "otp", ".apk", ".exe")):
                    score_add += 46
                    findings.append(f"Encoded Base64 payload in parameter '{k}' contains URL, script, or credential/malware lure")

    if frag:
        f_low = decoded_f.lower()
        if any(tok in f_low for tok in ("http://", "https://", "javascript:", "data:text/html", "base64", "login", "verify", "token=")):
            score_add += 39
            findings.append("Suspicious payload or destination hidden inside URL fragment (#)")
        elif len(frag.strip("#")) >= 4 and re.fullmatch(r"[a-z0-9_-]{4,24}", frag.strip("#").lower()):
            score_add += 19
            findings.append(f"Tracking/campaign fragment tag ('#{frag.strip('#')}') appended to URL")

    all_text_urls = re.findall(r"https?://[^\s<>\"']+", full_text or "", flags=re.IGNORECASE)
    if len(all_text_urls) >= 2:
        untrusted_extra = [
            (urllib.parse.urlparse(u).hostname or "").lower()
            for u in all_text_urls
            if not _is_trusted_domain((urllib.parse.urlparse(u).hostname or "").lower())
        ]
        if untrusted_extra:
            score_add += 35
            findings.append(f"Multiple links present with untrusted target(s): {', '.join(untrusted_extra[:2])}")

    if _is_trusted_domain(host) and (
        "%25" in full_low
        or any(ext in full_low for ext in HIGH_RISK_EXTENSIONS)
        or re.search(r"(?:^|[/?&])(redirect|next|url|goto|target|return_url)=", query, flags=re.IGNORECASE)
    ):
        score_add += 33
        findings.append(f"Trusted domain '{host}' used with redirect, encoded payload, or high-risk file reference")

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
        score_add += 49
        findings.append(f"High-risk executable/installer/archive extension detected ({detected_ext or 'binary/payload'})")
    elif any(path.endswith(ext) or f"{ext}?" in f"{path}?{query}" for ext in ARCHIVE_OR_SCRIPT_EXTENSIONS):
        score_add += 23
        findings.append(f"Archive or server-script extension in URL ({detected_ext or 'archive/script'})")

    if re.search(r"\.[a-z0-9]{2,5}\.(exe|apk|scr|bat|cmd|ps1|vbs|hta|jar|zip)\b", full_low):
        score_add += 53
        findings.append("Double-extension disguise pattern detected in URL")

    if not host:
        return score_add, findings

    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
    parts = [p for p in host.split(".") if p]
    tld = f".{parts[-1]}" if len(parts) >= 2 else ""
    root_dom = _root_domain(host)

    if is_ip:
        score_add += 41
        findings.append("Direct IPv4 address host instead of registered domain")
    if "xn--" in host:
        score_add += 44
        findings.append("Punycode (xn--) homoglyph/lookalike domain detected")
    if tld in SUSPICIOUS_TLDS:
        tld_pts = 37 if tld in {".pics", ".site", ".help", ".xyz", ".top", ".click"} else 31
        score_add += tld_pts
        findings.append(f"High-risk or disposable TLD ('{tld}') on '{host}'")

    matched_free = next((suf for suf in FREE_HOST_OR_TUNNEL_SUFFIXES if host.endswith(suf)), None)
    if matched_free:
        free_pts = 34 if matched_free in {".lovable.app", ".pages.dev", ".prod.page", ".trycloudflare.com"} else 27
        score_add += free_pts
        findings.append(f"Hosted on free/app/tunnel platform ('{matched_free}') commonly abused for phishing/scams")

    if root_dom in SHORTENER_DOMAINS or host in SHORTENER_DOMAINS:
        score_add += 36
        findings.append(f"URL shortener ('{host}') masks final destination")

    if scheme == "http" and not is_ip:
        score_add += 21
        findings.append("Unencrypted HTTP transport")

    sub_labels = parts[:-2] if len(parts) > 2 else []
    if len(sub_labels) >= 3:
        score_add += 19
        findings.append(f"Excessive subdomain nesting ({len(sub_labels)} levels)")

    gib_labels = [lbl for lbl in (parts[:-1] if len(parts) >= 2 else parts) if _is_gibberish_label(lbl)]
    if gib_labels:
        score_add += 38
        findings.append(f"Randomized/gibberish domain or subdomain token(s): {', '.join(gib_labels[:2])}")

    if host.count("-") >= 2:
        score_add += 17 + min(12, host.count("-") * 3)
        findings.append("Hyphenated/campaign-style domain structure")

    matched_lures = [tok for tok in SCAM_PHISHING_PATH_TOKENS if re.search(rf"(?:^|[/?&._-]){re.escape(tok)}(?:$|[/?&._-])", full_low)]
    if matched_lures:
        lure_pts = 36 if (tld in SUSPICIOUS_TLDS or matched_free or len(matched_lures) >= 2) else 25
        score_add += lure_pts
        findings.append(f"Phishing/scam lure path/domain keywords detected ({', '.join(matched_lures[:3])})")

    path_segs = [s for s in path.split("/") if s]
    gib_segs = [s for s in path_segs if _is_gibberish_label(s)]
    if gib_segs:
        score_add += 23
        findings.append(f"Randomized/tracking path token(s) detected ({', '.join(gib_segs[:2])})")

    if "%25" in full_low or full_low.count("%") >= 4:
        score_add += 22
        findings.append("Heavy or double URL percent-encoding used to obscure path/parameters")

    if len(frag) >= 32 and any(ch in frag for ch in ("=", "&", "%", "http", "base64")):
        score_add += 25
        findings.append("Suspicious fragment (#) payload used for client-side redirection or hiding data")

    path_ent = _shannon_entropy(path)
    if len(path) >= 24 and path_ent >= 4.2:
        score_add += 14
        findings.append("High-entropy randomized URL path")

    if findings:
        tie_offset = int(hashlib.md5(target_url.encode("utf-8", errors="ignore")).hexdigest()[:2], 16) % 7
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
                resp = fut.result(timeout=4.5)
            txt = getattr(resp, "text", None)
            if txt and txt.strip():
                return txt.strip()
        except FuturesTimeoutError:
            continue
        except Exception:
            continue

    return None


def _build_detailed_explanations(
    content_type: str,
    tier: str,
    score: int,
    target_url: str,
    host: str,
    scheme: str,
    reasons: list[str],
    text_data: str,
) -> tuple[str, str, str, str, str]:
    """Return detailed, logical, and relatable text for each UI explanation box."""
    target_display = target_url or host or (text_data or "").strip()[:100] or content_type

    if target_url:
        what_detected = (
            f"Scanned {content_type}: {target_display} — resolving to host '{host or 'unknown'}' over {scheme}."
        )
    elif host:
        what_detected = f"Scanned {content_type} targeting domain '{host}' ({scheme})."
    else:
        snippet = " ".join((text_data or "").split())[:110]
        what_detected = f"Scanned {content_type}: {snippet or 'Uploaded file/image payload'}."

    if tier == "SAFE":
        if host and _is_trusted_domain(host):
            why_status = (
                f"'{host}' is a well-established domain accessed over {scheme}, with no malware feed hits, "
                f"no deceptive redirects or encoded/hidden links, and no suspicious URL structure."
            )
            user_impact = (
                f"When visiting the genuine '{host}' domain, there is minimal risk of credential harvesting, "
                f"malware drops, or deceptive redirects—though you should still ensure the URL in your browser "
                f"matches '{host}' and not a lookalike address."
            )
            recommendation = (
                f"Safe to continue normally, while keeping everyday browser habits—verify the exact domain "
                f"('{host}') before signing in or sharing sensitive details."
            )
        else:
            why_status = (
                f"No threat-feed detections, phishing lures, hidden redirects, or abnormal URL/payload "
                f"patterns were found during structural and behavioral inspection ({'; '.join(reasons[:2])})."
            )
            user_impact = (
                "No immediate phishing, malware, or scam indicators were triggered, so typical browsing carries "
                "low risk—however, if you did not expect this link or message, remain cautious of any unexpected "
                "login prompts, downloads, or payment requests."
            )
            recommendation = (
                "Safe to proceed with standard security awareness; avoid entering sensitive credentials or "
                "downloading unexpected files unless you trust the sender."
            )
    elif tier == "SUSPICIOUS":
        joined_reasons = "; ".join(reasons[:3])
        why_status = (
            f"The scan flagged caution signals ({joined_reasons}). Even if it does not look overtly malicious "
            f"at first glance, these traits are frequently used to mask destinations, track users, or stage "
            f"deceptive landing pages."
        )
        user_impact = (
            "If you open or interact with this without verifying, you could be redirected to an unfamiliar "
            "site, shown misleading promotions/forms, or tricked into sharing account or personal details on a "
            "lookalike or unverified page."
        )
        recommendation = (
            "Pause before clicking, logging in, or sharing information—verify the official website or sender "
            "through a trusted channel first, and never enter passwords, OTPs, or card/UPI details here."
        )
    else:
        joined_reasons = "; ".join(reasons[:4])
        why_status = (
            f"Multiple high-risk threat indicators matched ({joined_reasons}). Attackers commonly combine "
            f"disposable/free hosts, deceptive paths/brands, hidden redirects/payloads, or scam/malware lures "
            f"to deceive users."
        )
        user_impact = (
            "Proceeding carries a serious risk of phishing/account takeover, financial or UPI fraud, deceptive "
            "scams, or downloading trojanized/malicious files onto your phone or computer."
        )
        recommendation = (
            "Do not open the link, scan/pay via QR, or download any file from it. Block/report the source "
            "and access any legitimate service directly via its official app or bookmarked address."
        )

    signal_summary = "; ".join(reasons[:3]) if reasons else "Clean baseline check"
    technical_evidence = (
        f"Score: {score}/100 ({tier}) | Host: {host or 'N/A'} | Protocol: {scheme} | "
        f"Key Signals: {signal_summary}"
    )

    return what_detected, why_status, user_impact, technical_evidence, recommendation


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
    dom_age = heur.get("domain_age") or {}

    target_url = _extract_first_url(text_data) or (beh.get("final_url") or "")
    parsed = urllib.parse.urlparse(target_url) if target_url else None
    host = ((parsed.hostname if parsed else "") or heur.get("domain") or "").lower().strip()
    scheme = ((parsed.scheme if parsed else "") or (heur.get("protocol") or "https")).upper()

    score = 12
    reasons: list[str] = []

    if gsb.get("is_dangerous"):
        score += 75
        reasons.append(f"Flagged by Safe Browsing ({gsb.get('threat_type') or 'threat'})")

    vt_mal = int(vt.get("malicious") or 0)
    vt_sus = int(vt.get("suspicious") or 0)
    if vt_mal >= 2:
        score += 65
        reasons.append(f"{vt_mal} security vendors flagged as malicious")
    elif vt_mal == 1:
        score += 42
        reasons.append("1 security vendor flagged as malicious")
    if vt_sus >= 2:
        score += 21
        reasons.append(f"{vt_sus} security vendors flagged as suspicious")

    if uh.get("listed"):
        score += 70
        reasons.append(f"Listed in active malware feed ({uh.get('threat') or 'URLhaus'})")

    trick_score, trick_reasons = _detect_hidden_or_tricky_payloads(target_url, text_data or "")
    if trick_score > 0:
        score += trick_score
        reasons.extend(trick_reasons)

    pat_score, pat_reasons = _detect_abnormal_url_patterns(target_url)
    if pat_score > 0:
        score += pat_score
        reasons.extend(pat_reasons)

    if (
        _is_trusted_domain(host)
        and not gsb.get("is_dangerous")
        and not uh.get("listed")
        and vt_mal == 0
        and trick_score == 0
        and pat_score == 0
    ):
        clean_reasons = [
            f"Recognized legitimate domain '{host}' with clean threat intelligence",
            "No hidden redirects, encoded payloads, brand spoofing, or risky extensions detected",
        ]
        what_d, why_s, impact_s, ev_s, rec_s = _build_detailed_explanations(
            content_type, "SAFE", 12, target_url, host, scheme, clean_reasons, text_data
        )
        return 12, clean_reasons, what_d, why_s, impact_s, ev_s, rec_s

    if dom_age.get("checked") and dom_age.get("is_newly_registered"):
        age_d = dom_age.get("age_days")
        if age_d is not None and age_d <= 30:
            score += 42
            reasons.append(f"Newly registered domain ({age_d} days old)")
        else:
            score += 24
            reasons.append(f"Recently registered domain ({age_d} days old)")

    blob = f"{text_data or ''} {beh.get('text_snippet') or ''}".lower()
    if "upi://" in blob:
        score += 38
        reasons.append("UPI payment URI detected—verify recipient and amount carefully")

    apk_hits = [tok for tok in APK_CHEAT_TOKENS if tok in blob]
    if apk_hits:
        score += 40
        reasons.append(f"Unofficial APK/cheat/mod lure detected ({', '.join(apk_hits[:3])})")

    scam_hits = [tok for tok in SCAM_LURE_TOKENS if tok in blob]
    if scam_hits:
        score += 30
        reasons.append(f"Social engineering / scam lure keyword detected ({', '.join(scam_hits[:3])})")

    email_src = data.get("source_email_forensics") or {}
    if email_src.get("status") == "checked":
        if email_src.get("is_disposable"):
            score += 55
            reasons.append("Disposable/temporary email address detected")
        if email_src.get("is_punycode"):
            score += 45
            reasons.append("Punycode sender domain detected")
        if email_src.get("free_provider_impersonation"):
            score += 42
            reasons.append("Free email provider impersonating official/brand sender")
        if email_src.get("brand_mismatch_in_domain"):
            score += 40
            reasons.append("Brand spoofing detected in sender domain")
        if email_src.get("risky_tld"):
            score += 30
            reasons.append("High-risk TLD in sender domain")
        e_dns = email_src.get("dns") or {}
        if e_dns and not e_dns.get("has_mx"):
            score += 30
            reasons.append("Sender domain has no MX record")

    if not reasons:
        score = 15
        reasons.append("No malicious indicators, hidden payloads, or abnormal URL patterns detected")

    clamped = max(0, min(100, int(score)))
    tier = get_tier(clamped)
    what_d, why_s, impact_s, ev_s, rec_s = _build_detailed_explanations(
        content_type, tier, clamped, target_url, host, scheme, reasons, text_data
    )
    return clamped, reasons[:8], what_d, why_s, impact_s, ev_s, rec_s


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
    cache_key = f"{content_type}|{(text_data or '')[:300]}|{img_hash}|{intel_key}"

    cached = RESULT_CACHE.get(cache_key)
    if cached and (time.monotonic() - cached[0]) <= CACHE_TTL_SECONDS:
        return dict(cached[1])

    risk_score, reasons, what_detected, why_status, user_impact, technical_evidence, recommendation = (
        _evaluate_score_and_reasons(content_type, text_data or "", extra_intel or {})
    )
    tier = get_tier(risk_score)

    default_summary = f"{what_detected} {why_status}"
    ai_summary = default_summary
    if (time.monotonic() - start_ts) < (MAX_PIPELINE_SECONDS - 1.5):
        summary_prompt = (
            f"Write a clear, logical, relatable 2-sentence security summary for {content_type}.\n"
            f"Detected: {what_detected}\n"
            f"Verdict: {tier} ({risk_score}/100)\n"
            f"Why: {why_status}\n"
            f"User Impact: {user_impact}"
        )
        ai_out = _call_gemini_safe(summary_prompt, image_bytes=image_bytes)
        if ai_out and len(ai_out.strip()) >= 30:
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
        "reasons": reasons,
        "summary": ai_summary,
        "recommendation": recommendation,
    }

    RESULT_CACHE[cache_key] = (time.monotonic(), dict(result))
    return result
