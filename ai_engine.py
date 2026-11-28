import os
import json
import hashlib
import io
import re
import math
import time
import base64
import urllib.parse
import ssl
import socket
import requests
from datetime import datetime, timezone
from google import genai
from PIL import Image

GEMINI_KEY = (os.getenv("GEMINI_API_KEY") or "").strip()
GROQ_KEY = (os.getenv("GROQ_API_KEY") or "").strip()
OPENROUTER_KEY = (os.getenv("OPENROUTER_API_KEY") or "").strip()

gemini_client = genai.Client(api_key=GEMINI_KEY) if GEMINI_KEY else None

RESULT_CACHE = {}
CACHE_TTL_SECONDS = 300
MAX_CACHE_ITEMS = 256
RDAP_CACHE = {}

VISION_MODELS = [
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite",
    "gemini-3.5-flash-lite",
    "gemini-3.5-flash",
]

TEXT_GEMINI_MODELS = [
    "gemini-2.5-flash-lite",
    "gemini-2.5-flash",
    "gemini-3.5-flash-lite",
    "gemini-3.5-flash",
]

HIGH_RISK_VISUAL_TOKENS = (
    ".exe", ".apk", ".bat", ".ps1", ".vbs", ".scr", ".hta", ".jar",
    "payload", "shellcode", "unsigned char buf", "bypass", "exploit",
    "meterpreter", "reverse shell", "bind shell", "mimikatz", "ransomware",
    "keylogger", "trojan", "dropper", "rat", "msfvenom", "nc -e", "powershell -enc"
)

MEDIUM_HIGH_VISUAL_TOKENS = (
    "http.server", "directory listing", "index of /", "credential",
    "password", "otp", "cvv", "pin", "upi://", "kyc", "verify account",
    "claim prize", "free reward", "mod apk", "cheat", "hack tool"
)

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "bl.ink", "rebrand.ly", "lnkd.in"
}

TUNNEL_OR_CLOUD_HOSTS = (
    "ngrok", "trycloudflare.com", "loca.lt", "serveo.net", "pages.dev",
    "onrender.com", "herokuapp.com", "vercel.app", "netlify.app", "web.app",
    "firebaseapp.com", "github.io", "glitch.me", "repl.co", "workers.dev"
)

SCHEDULING_OR_FORM_HOSTS = (
    "calendly.com", "forms.gle", "docs.google.com", "typeform.com", "jotform.com"
)

RISKY_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".loan",
    ".work", ".date", ".racing", ".party", ".country", ".stream", ".download",
    ".rest", ".icu", ".buzz", ".monster", ".surf", ".cyou"
}

APK_CHEAT_TOKENS = (
    "apk", "mod", "cheat", "hack", "aimbot", "wallhack", "esp", "panel",
    "injector", "cracked", "free-fire", "bgmi", "pubg"
)

LOGIN_LURE_TOKENS = (
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "account", "password", "reset", "security", "kyc", "wallet", "auth",
    "update", "confirm", "session", "invoice", "billing"
)

BRAND_KEYWORDS = (
    "google", "facebook", "instagram", "whatsapp", "paypal", "apple", "microsoft",
    "amazon", "netflix", "bank", "sbi", "hdfc", "icici", "axis", "paytm", "upi"
)


def get_tier(score: int) -> str:
    s = max(0, min(100, int(score)))
    if s <= 30:
        return "SAFE"
    if s <= 60:
        return "SUSPICIOUS"
    return "HIGH RISK"


def _extract_email_from_text(txt: str) -> str:
    m = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", (txt or "").strip())
    return m.group(0).lower() if m else ""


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


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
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
    has_mixed_digits_letters = digits >= 2 and any(c.isalpha() for c in clean)
    low_vowel_ratio = (vowels / float(len(clean))) < 0.22 and len(clean) >= 8
    return bool(ent >= 3.2 and (has_mixed_digits_letters or low_vowel_ratio or len(clean) >= 11))


def _get_domain_age_rdap(domain: str) -> dict:
    dom = (domain or "").lower().strip().lstrip("www.")
    if not dom or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", dom):
        return {"checked": False, "is_newly_registered": False, "age_days": None, "created_date": None}

    now_ts = time.time()
    cached = RDAP_CACHE.get(dom)
    if cached and (now_ts - cached[0]) < 86400:
        return cached[1]

    parts = dom.split(".")
    root_dom = ".".join(parts[-2:]) if len(parts) >= 2 else dom

    info = {"checked": False, "is_newly_registered": False, "age_days": None, "created_date": None}
    try:
        r = requests.get(f"https://rdap.org/domain/{root_dom}", timeout=5, headers={"Accept": "application/rdap+json"})
        if r.status_code == 200:
            payload = r.json()
            for ev in payload.get("events") or []:
                if (ev.get("eventAction") or "").lower() == "registration" and ev.get("eventDate"):
                    dt_str = ev["eventDate"]
                    dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    age_days = max(0, int((datetime.now(timezone.utc) - dt).days))
                    info = {
                        "checked": True,
                        "is_newly_registered": age_days <= 90,
                        "age_days": age_days,
                        "created_date": dt.date().isoformat()
                    }
                    break
    except Exception:
        pass

    RDAP_CACHE[dom] = (now_ts, info)
    return info


def _check_tls_valid(host: str) -> bool:
    if not host or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return False
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                ssock.getpeercert()
                return True
    except Exception:
        return False


def _probe_http_behaviour(url: str) -> dict:
    beh = {
        "http_status": None,
        "final_url": url,
        "redirect_count": 0,
        "cross_domain_redirect": False,
        "title": "",
        "bot_blocked_or_evasive": False,
        "sparse_or_js_page": False,
        "meta_refresh_detected": False,
        "has_password_field": False,
        "has_credential_inputs": False,
        "has_file_upload": False,
        "external_form_actions": [],
        "suspicious_form_actions": [],
        "script_obfuscation_hits": [],
        "hidden_iframes": 0,
        "urgency_keywords_found": [],
        "text_snippet": ""
    }
    if not url or not url.lower().startswith(("http://", "https://")):
        return beh

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    }
    try:
        resp = requests.get(url, headers=headers, timeout=7, allow_redirects=True)
        beh["http_status"] = resp.status_code
        beh["final_url"] = resp.url or url
        beh["redirect_count"] = len(resp.history or [])

        orig_host = (urllib.parse.urlparse(url).hostname or "").lower()
        final_host = (urllib.parse.urlparse(beh["final_url"]).hostname or "").lower()
        if orig_host and final_host and orig_host != final_host:
            beh["cross_domain_redirect"] = True

        html = resp.text or ""
        low_html = html.lower()

        title_m = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
        if title_m:
            beh["title"] = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120]

        if resp.status_code in (403, 429, 503) or any(
            k in low_html for k in ("cf-browser-verification", "checking your browser", "enable javascript and cookies", "captcha", "access denied")
        ):
            beh["bot_blocked_or_evasive"] = True

        if re.search(r'<meta[^>]+http-equiv=["\']?refresh["\']?', low_html):
            beh["meta_refresh_detected"] = True

        visible_txt = re.sub(r"<script[^>]*>.*?</script>|<style[^>]*>.*?</style>|<[^>]+>", " ", html, flags=re.DOTALL | re.IGNORECASE)
        visible_txt = re.sub(r"\s+", " ", visible_txt).strip()
        beh["text_snippet"] = visible_txt[:400]
        if len(visible_txt) < 80 and ("<script" in low_html or resp.status_code == 200):
            beh["sparse_or_js_page"] = True

        if re.search(r'type=["\']?password["\']?', low_html):
            beh["has_password_field"] = True
        if re.search(r'(?:name|id|placeholder)=["\']?[^"\']*(?:user|email|login|otp|card|cvv|pin|phone|mobile)', low_html):
            beh["has_credential_inputs"] = True
        if re.search(r'type=["\']?file["\']?', low_html):
            beh["has_file_upload"] = True

        for act in re.findall(r'<form[^>]*action=["\']([^"\']*)["\']', html, flags=re.IGNORECASE):
            act_s = act.strip()
            if act_s.startswith(("http://", "https://")):
                act_host = (urllib.parse.urlparse(act_s).hostname or "").lower()
                if act_host and final_host and act_host != final_host:
                    beh["external_form_actions"].append(act_s)
            elif act_s in ("", "#", "javascript:void(0)", "javascript:;"):
                beh["suspicious_form_actions"].append(act_s or "<empty>")

        obf_patterns = {
            "eval(": "eval()",
            "unescape(": "unescape()",
            "fromcharcode": "String.fromCharCode",
            "atob(": "atob()",
            "document.write(": "document.write()"
        }
        for pat, label in obf_patterns.items():
            if pat in low_html:
                beh["script_obfuscation_hits"].append(label)

        hidden_iframes = re.findall(r'<iframe[^>]+(?:display\s*:\s*none|visibility\s*:\s*hidden|width=["\']?0["\']?|height=["\']?0["\']?)', low_html)
        beh["hidden_iframes"] = len(hidden_iframes)

        urg_terms = ("urgent", "immediately", "suspended", "verify now", "account locked", "within 24 hours", "last warning")
        beh["urgency_keywords_found"] = [t for t in urg_terms if t in low_html]
    except Exception:
        pass

    return beh


def build_and_enrich_intel(content_type: str, text_data: str, intel: dict) -> dict:
    enriched = dict(intel or {})
    target_url = _extract_first_url(text_data)
    if not target_url and isinstance(enriched.get("behaviour"), dict):
        target_url = _extract_first_url(enriched["behaviour"].get("final_url") or "")

    if not target_url:
        return enriched

    parsed = urllib.parse.urlparse(target_url)
    host = (parsed.hostname or "").lower().strip()
    scheme = (parsed.scheme or "https").lower()
    path = parsed.path or "/"
    query = parsed.query or ""
    frag = parsed.fragment or ""

    existing_heur = dict(enriched.get("heuristics") or {})
    existing_beh = dict(enriched.get("behaviour") or {})
    existing_path = dict(existing_heur.get("path_context") or {})
    existing_wrap = dict(existing_heur.get("wrapper_cloak") or {})
    existing_oauth = dict(existing_heur.get("oauth_analysis") or {})
    existing_age = dict(existing_heur.get("domain_age") or {})
    existing_ssl = dict(existing_heur.get("ssl") or {})

    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host))
    host_labels = [p for p in host.split(".") if p] if host and not is_ip else []
    sub_labels = host_labels[:-2] if len(host_labels) > 2 else []
    gib_subs = [lbl for lbl in sub_labels if _is_gibberish_label(lbl)]

    tld = f".{host_labels[-1]}" if len(host_labels) >= 2 else ""
    risky_tld = tld in RISKY_TLDS
    is_punycode = "xn--" in host or any(p.startswith("xn--") for p in host_labels)
    has_at_trap = "@" in (parsed.netloc or "")
    tunnel_cloud = any(tok in host for tok in TUNNEL_OR_CLOUD_HOSTS)
    sched_form = any(tok in host for tok in SCHEDULING_OR_FORM_HOSTS)

    segs = [s for s in path.split("/") if s]
    gib_segs = [s for s in segs if _is_gibberish_label(s)]
    low_full = f"{host}{path}?{query}#{frag}".lower()

    apk_hits = [tok.strip() for tok in APK_CHEAT_TOKENS if tok.strip() in low_full]
    login_hits = [tok for tok in LOGIN_LURE_TOKENS if tok in low_full]

    root_dom = ".".join(host_labels[-2:]) if len(host_labels) >= 2 else host
    brand_mismatches = [b for b in BRAND_KEYWORDS if b in low_full and b not in root_dom]

    is_shortener = root_dom in SHORTENER_DOMAINS or host in SHORTENER_DOMAINS
    has_short_code = bool(is_shortener and len(segs) >= 1 and len(segs[0]) >= 3)
    has_shared_user_path = bool(
        re.search(r"/(?:u|user|users|profile|s|share|shared|d|drive|view|c|channel|form|d/e)/[^/]+", path, flags=re.IGNORECASE)
    )

    if "domain" not in existing_heur:
        existing_heur["domain"] = host
    if "protocol" not in existing_heur:
        existing_heur["protocol"] = scheme.upper()
    if "is_ip_host" not in existing_heur:
        existing_heur["is_ip_host"] = is_ip
    if "is_punycode" not in existing_heur:
        existing_heur["is_punycode"] = is_punycode
    if "has_at_trap" not in existing_heur:
        existing_heur["has_at_trap"] = has_at_trap
    if "risky_tld" not in existing_heur:
        existing_heur["risky_tld"] = risky_tld
    if "tunnel_or_cloud_host" not in existing_heur:
        existing_heur["tunnel_or_cloud_host"] = tunnel_cloud
    if "subdomain_count" not in existing_heur:
        existing_heur["subdomain_count"] = len(sub_labels)
    if "gibberish_subdomains" not in existing_heur:
        existing_heur["gibberish_subdomains"] = gib_subs
    if "path_length" not in existing_heur:
        existing_heur["path_length"] = len(path)
    if "url_entropy" not in existing_heur:
        existing_heur["url_entropy"] = round(_shannon_entropy(path + query), 2)

    if "tls_valid" not in existing_ssl:
        existing_ssl["tls_valid"] = _check_tls_valid(host) if scheme == "https" else False
    existing_heur["ssl"] = existing_ssl

    if not existing_age.get("checked"):
        existing_age = _get_domain_age_rdap(host)
    existing_heur["domain_age"] = existing_age

    qs = urllib.parse.parse_qs(query, keep_blank_values=True)
    ext_wrapped = []
    nested_wrapped = False
    decoded_b64_lures = []
    double_encoded = "%25" in low_full

    for k, vals in qs.items():
        for v in vals:
            low_v = v.lower()
            if re.search(r"https?%3a//|https?://", low_v):
                nested_wrapped = True
                m_u = re.search(r"https?://([a-z0-9.-]+)", urllib.parse.unquote(v), flags=re.IGNORECASE)
                if m_u and m_u.group(1).lower() != host:
                    ext_wrapped.append(m_u.group(1).lower())
            if len(v) >= 12 and re.match(r"^[A-Za-z0-9+/=_-]+$", v):
                try:
                    padded = v + "=" * ((4 - len(v) % 4) % 4)
                    dec = base64.urlsafe_b64decode(padded).decode("utf-8", errors="ignore").lower()
                    if any(tok in dec for tok in ("http", "login", "verify", "password", "otp", "upi")):
                        decoded_b64_lures.append(k)
                except Exception:
                    pass

    if "external_wrapped_hosts" not in existing_wrap:
        existing_wrap["external_wrapped_hosts"] = list(dict.fromkeys(ext_wrapped))
    if "has_nested_wrapped_url" not in existing_wrap:
        existing_wrap["has_nested_wrapped_url"] = nested_wrapped
    if "decoded_base64_lures" not in existing_wrap:
        existing_wrap["decoded_base64_lures"] = decoded_b64_lures
    if "double_encoded_url" not in existing_wrap:
        existing_wrap["double_encoded_url"] = double_encoded
    if "has_fragment_payload" not in existing_wrap:
        existing_wrap["has_fragment_payload"] = len(frag) >= 24
    existing_heur["wrapper_cloak"] = existing_wrap

    red_keys = {"redirect", "redirect_uri", "redirect_url", "next", "return", "return_url", "url", "dest", "destination", "target", "goto"}
    ext_red = []
    susp_params = []
    smuggle_hits = []
    b64_query = False
    risky_scopes = []

    for k, vals in qs.items():
        lk = k.lower()
        if lk in red_keys or "redirect" in lk or "url" in lk:
            smuggle_hits.append(k)
        for v in vals:
            lv = v.lower()
            if lv.startswith(("javascript:", "data:", "vbscript:")):
                susp_params.append(f"{k}={v[:30]}")
            if lk in red_keys and lv.startswith(("http://", "https://")):
                rh = (urllib.parse.urlparse(lv).hostname or "").lower()
                if rh and rh != host:
                    ext_red.append(v[:80])
            if len(v) >= 16 and re.match(r"^[A-Za-z0-9+/_-]{16,}={0,2}$", v):
                b64_query = True
            for sc in ("mail", "drive", "admin", "write", "offline_access", "openid", "profile", "email"):
                if sc in lv and sc not in risky_scopes:
                    risky_scopes.append(sc)

    is_oauth = any(tok in low_full for tok in ("/oauth", "oauth2", "/authorize", "client_id=", "redirect_uri="))
    if "external_redirect_params" not in existing_oauth:
        existing_oauth["external_redirect_params"] = ext_red
    if "suspicious_param_values" not in existing_oauth:
        existing_oauth["suspicious_param_values"] = susp_params
    if "risky_oauth_scopes" not in existing_oauth:
        existing_oauth["risky_oauth_scopes"] = risky_scopes
    if "is_oauth_or_auth_flow" not in existing_oauth:
        existing_oauth["is_oauth_or_auth_flow"] = is_oauth
    if "has_truncated_ellipsis" not in existing_oauth:
        existing_oauth["has_truncated_ellipsis"] = "..." in target_url or "…" in target_url
    if "smuggle_or_affiliate_params" not in existing_oauth:
        existing_oauth["smuggle_or_affiliate_params"] = list(dict.fromkeys(smuggle_hits))
    if "has_base64_query_blob" not in existing_oauth:
        existing_oauth["has_base64_query_blob"] = b64_query
    existing_heur["oauth_analysis"] = existing_oauth

    if "apk_or_cheat_lure_tokens" not in existing_path:
        existing_path["apk_or_cheat_lure_tokens"] = apk_hits
    if "gibberish_path_segments" not in existing_path:
        existing_path["gibberish_path_segments"] = gib_segs
    if "login_or_lure_tokens" not in existing_path:
        existing_path["login_or_lure_tokens"] = login_hits
    if "lure_on_ugc_or_profile_path" not in existing_path:
        existing_path["lure_on_ugc_or_profile_path"] = bool(login_hits and has_shared_user_path)
    if "lure_on_tunnel_or_cloud_host" not in existing_path:
        existing_path["lure_on_tunnel_or_cloud_host"] = bool(login_hits and tunnel_cloud)
    if "has_short_code" not in existing_path:
        existing_path["has_short_code"] = has_short_code
    if "is_url_shortener" not in existing_path:
        existing_path["is_url_shortener"] = is_shortener
    if "has_shared_user_path" not in existing_path:
        existing_path["has_shared_user_path"] = has_shared_user_path
    if "is_scheduling_or_form_host" not in existing_path:
        existing_path["is_scheduling_or_form_host"] = sched_form
    if "brand_mismatch_tokens" not in existing_path:
        existing_path["brand_mismatch_tokens"] = brand_mismatches
    if "has_double_dash_trick" not in existing_path:
        existing_path["has_double_dash_trick"] = "--" in host or "--" in path
    if "encoded_percent_count" not in existing_path:
        existing_path["encoded_percent_count"] = low_full.count("%")
    existing_heur["path_context"] = existing_path

    enriched["heuristics"] = existing_heur

    if existing_beh.get("http_status") is None and not existing_beh.get("final_url"):
        probed = _probe_http_behaviour(target_url)
        for k, v in probed.items():
            if k not in existing_beh or existing_beh[k] in (None, "", [], False, 0):
                existing_beh[k] = v
    else:
        existing_beh.setdefault("final_url", target_url)
    enriched["behaviour"] = existing_beh

    return enriched


def _extract_email_from_text(txt: str) -> str:
    m = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", (txt or "").strip())
    return m.group(0).lower() if m else ""


def _prepare_image_for_vision(image_bytes: bytes) -> Image.Image:
    img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    max_dim = 1024
    w, h = img.size
    if max(w, h) > max_dim:
        scale = max_dim / float(max(w, h))
        img = img.resize((max(1, int(w * scale)), max(1, int(h * scale))))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80, optimize=True)
    buf.seek(0)
    return Image.open(buf)


def compute_behavioral_score(content_type: str, text_data: str, intel: dict) -> tuple[int, list[str]]:
    score = 8
    reasons = []

    data = intel or {}
    report = data if "behaviour" in data else next(iter(data.get("embedded_urls_intel") or []), {})

    gsb = report.get("google_safe_browsing") or {}
    vt = report.get("virustotal") or {}
    uh = report.get("urlhaus_threat_feed") or {}
    heur = report.get("heuristics") or {}
    beh = report.get("behaviour") or {}
    ssl_info = heur.get("ssl") or {}
    wrap_info = heur.get("wrapper_cloak") or {}
    oauth_info = heur.get("oauth_analysis") or {}
    path_ctx = heur.get("path_context") or {}
    dom_age = heur.get("domain_age") or {}

    if gsb.get("is_dangerous"):
        score += 75
        reasons.append(f"Flagged by Safe Browsing ({gsb.get('threat_type')})")

    vt_mal = int(vt.get("malicious") or 0)
    vt_sus = int(vt.get("suspicious") or 0)
    if vt_mal >= 2:
        score += 65
        reasons.append(f"{vt_mal} security vendors flagged URL as malicious")
    elif vt_mal == 1:
        score += 42
        reasons.append("1 security vendor flagged URL as malicious")
    if vt_sus >= 1:
        score += 20
        reasons.append(f"{vt_sus} security vendor(s) marked URL suspicious")

    if uh.get("listed"):
        score += 70
        reasons.append(f"Listed in active malware feed ({uh.get('threat') or 'URLhaus'})")

    apk_cheat_hits = path_ctx.get("apk_or_cheat_lure_tokens") or []
    if len(apk_cheat_hits) >= 2:
        score += 42
        reasons.append(
            f"Unofficial APK/panel/cheat/mod lure terms detected ({', '.join(apk_cheat_hits[:4])})—high risk of trojanized packages or account/device bans"
        )
    elif len(apk_cheat_hits) == 1:
        score += 28
        reasons.append(
            f"APK/mod/cheat/gaming lure keyword detected ({apk_cheat_hits[0]})—verify package authenticity and avoid untrusted installers"
        )

    gib_subs = heur.get("gibberish_subdomains") or []
    gib_paths = path_ctx.get("gibberish_path_segments") or []
    if gib_subs:
        score += 36
        reasons.append(
            f"Randomized/gibberish subdomain label(s) ({', '.join(gib_subs)}) on '{heur.get('domain')}' regardless of TLD"
        )
    if gib_paths:
        score += 22
        reasons.append(
            f"Randomized/gibberish URL path segment(s) detected ({', '.join(gib_paths[:2])})"
        )

    if wrap_info.get("external_wrapped_hosts"):
        score += 54
        reasons.append(
            f"Outer link wraps external target host(s): {', '.join(wrap_info['external_wrapped_hosts'])}"
        )
    elif wrap_info.get("has_nested_wrapped_url"):
        score += 36
        reasons.append("Nested URL or encoded destination embedded inside link wrapper")

    if wrap_info.get("decoded_base64_lures"):
        score += 48
        reasons.append("Decoded Base64 parameter reveals embedded URL or login/verification lure")

    if wrap_info.get("double_encoded_url"):
        score += 32
        reasons.append("Double percent-encoding used to disguise underlying target or parameters")

    if wrap_info.get("has_fragment_payload"):
        score += 22
        reasons.append("Long URL fragment (#) payload—often used for client-side routing or credential tricks")

    if dom_age.get("checked") and dom_age.get("is_newly_registered"):
        age_d = dom_age.get("age_days")
        if age_d is not None and age_d <= 30:
            score += 45
            reasons.append(f"Very fresh domain registration ({age_d} days old, created {dom_age.get('created_date')})")
        else:
            score += 28
            reasons.append(f"Recently registered domain ({age_d} days old, created {dom_age.get('created_date')})")

    if oauth_info.get("external_redirect_params"):
        score += 55
        reasons.append(
            f"Parameter redirects to external domain: {oauth_info['external_redirect_params'][0]}"
        )
    if oauth_info.get("suspicious_param_values"):
        score += 58
        reasons.append("Executable/script scheme (javascript:/data:/vbscript:) inside URL query")
    if oauth_info.get("risky_oauth_scopes"):
        score += 38
        reasons.append(f"High-privilege OAuth scopes requested: {', '.join(oauth_info['risky_oauth_scopes'])}")
    if oauth_info.get("is_oauth_or_auth_flow") and oauth_info.get("has_truncated_ellipsis"):
        score += 55
        reasons.append("Truncated OAuth flow URL hiding redirect_uri or client_id parameters")
    elif oauth_info.get("is_oauth_or_auth_flow"):
        score += 36
        reasons.append("OAuth/authentication flow detected—verify client_id, redirect_uri, and consent permissions")

    smuggle_params = oauth_info.get("smuggle_or_affiliate_params") or []
    if smuggle_params and oauth_info.get("has_base64_query_blob"):
        score += 44
        reasons.append(f"Base64-encoded payload paired with tracking/redirect params ({', '.join(smuggle_params[:3])})")
    elif smuggle_params:
        score += 24
        reasons.append(f"Tracking/redirect/session parameters present ({', '.join(smuggle_params[:3])})")
    elif oauth_info.get("has_base64_query_blob"):
        score += 22
        reasons.append("Encoded Base64 string detected in URL query")

    if path_ctx.get("lure_on_ugc_or_profile_path"):
        score += 56
        reasons.append(
            f"Login/credential lure ({', '.join(path_ctx.get('login_or_lure_tokens') or [])}) inside profile/resume/UGC path"
        )
    if path_ctx.get("lure_on_tunnel_or_cloud_host"):
        score += 55
        reasons.append(
            f"Login/verification lure ({', '.join(path_ctx.get('login_or_lure_tokens') or [])}) on tunneling/cloud host"
        )
    elif path_ctx.get("login_or_lure_tokens") and not heur.get("is_ip_host"):
        score += 28
        reasons.append(
            f"Credential/account lure keyword in URL host/path/query: {', '.join(path_ctx.get('login_or_lure_tokens')[:4])}"
        )

    final_u_str = beh.get("final_url") or ""
    full_target_blob = f"{text_data or ''} {heur.get('domain') or ''} {final_u_str}".lower()

    scam_lure_tokens = (
        "claim", "prize", "prizes", "winner", "won", "reward", "lottery",
        "gift", "free-gift", "bonus", "spin", "lucky", "jackpot"
    )
    scam_lure_hits = [tok for tok in scam_lure_tokens if tok in full_target_blob]
    if scam_lure_hits:
        score += 34 if len(scam_lure_hits) >= 2 else 26
        reasons.append(
            f"Prize/reward/winner scam lure keywords detected ({', '.join(scam_lure_hits[:4])})"
        )

    auth_lure_tokens = (
        "login", "log-in", "signin", "sign-in", "verify", "verification",
        "account", "password", "reset", "security-check", "kyc", "wallet", "auth"
    )
    auth_lure_hits = [tok for tok in auth_lure_tokens if tok in full_target_blob]
    if len(auth_lure_hits) >= 2:
        score += 34
        reasons.append(
            f"Multiple login/account/verification lure keywords in target ({', '.join(auth_lure_hits[:4])})"
        )
    elif len(auth_lure_hits) == 1:
        score += 24
        reasons.append(
            f"Login/verification/account lure keyword in target ({auth_lure_hits[0]})"
        )

    payment_upi_tokens = (
        "upi://", "gpay", "phonepe", "paytm", "bhim", "upi",
        "refund", "cashback", "collect", "mandate", "bank", "invoice", "payment"
    )
    payment_upi_hits = [tok for tok in payment_upi_tokens if tok in full_target_blob]
    if "upi://" in full_target_blob:
        score += 46
        reasons.append("Direct UPI payment URI detected in payload—verify recipient, amount, and intent carefully before proceeding")
    elif len(payment_upi_hits) >= 2:
        score += 32
        reasons.append(f"Payment/UPI/refund/bank lure keywords detected ({', '.join(payment_upi_hits[:4])})")
    elif len(payment_upi_hits) == 1:
        score += 22
        reasons.append(f"Payment/UPI/refund lure keyword detected ({payment_upi_hits[0]})")

    if "qr" in (content_type or "").lower() and (
        path_ctx.get("has_short_code")
        or path_ctx.get("is_url_shortener")
        or wrap_info.get("has_nested_wrapped_url")
        or oauth_info.get("external_redirect_params")
        or int(beh.get("redirect_count") or 0) >= 1
    ):
        score += 22
        reasons.append("QR payload uses shortener, redirect chain, or wrapped destination that hides the final landing target")

    if path_ctx.get("has_short_code"):
        score += 32
        reasons.append(
            f"URL shortener link ('{heur.get('domain')}') masks the final destination behind a short path"
        )
    elif path_ctx.get("is_url_shortener"):
        score += 24
        reasons.append(f"Hosted on URL shortener domain ('{heur.get('domain')}')")

    if path_ctx.get("has_shared_user_path"):
        score += 30
        reasons.append(
            f"User-created/shared path on '{heur.get('domain')}'—legitimate platforms are often used as a shell to host phishing or scam lures"
        )
    elif path_ctx.get("is_scheduling_or_form_host"):
        score += 26
        reasons.append(
            f"Hosted on scheduling/meeting/form platform ('{heur.get('domain')}')—frequently abused for fake interview/meeting/credential lures"
        )

    if path_ctx.get("brand_mismatch_tokens"):
        score += 36
        reasons.append(
            f"Brand/service keyword ({', '.join(path_ctx.get('brand_mismatch_tokens') or [])}) outside official root domain"
        )

    if path_ctx.get("has_double_dash_trick"):
        score += 18
        reasons.append("Consecutive hyphen/dash obfuscation pattern in URL")

    if int(path_ctx.get("encoded_percent_count") or 0) >= 3:
        score += 18
        reasons.append("Heavy percent-encoding obscuring URL path or query")

    if heur.get("is_ip_host"):
        score += 38
        reasons.append("Direct IP address host instead of registered domain")
    if heur.get("is_punycode"):
        score += 40
        reasons.append("Punycode (xn--) homoglyph/lookalike domain")
    if heur.get("has_at_trap"):
        score += 36
        reasons.append("'@' trap in URL authority/redirect syntax")
    if heur.get("risky_tld"):
        score += 30
        reasons.append(f"High-risk or disposable TLD on '{heur.get('domain')}'")
    if heur.get("tunnel_or_cloud_host"):
        score += 32
        reasons.append(f"Hosted on tunneling/free/cloud platform ('{heur.get('domain')}') often used for instant phishing")
    if int(heur.get("subdomain_count") or 0) >= 3:
        score += 18
        reasons.append("Multi-level subdomain structure potentially masking target")
    if float(heur.get("url_entropy") or 0) >= 4.4 and int(heur.get("path_length") or 0) > 20:
        score += 16
        reasons.append("High-entropy / randomized path string")

    has_any_lure = bool(scam_lure_hits or auth_lure_hits or payment_upi_hits or path_ctx.get("login_or_lure_tokens"))

    if heur.get("protocol") == "HTTP" and not heur.get("is_ip_host"):
        score += 20
        reasons.append("Unencrypted HTTP transport")
        if has_any_lure or int(heur.get("subdomain_count") or 0) >= 2:
            score += 14
            reasons.append("Unencrypted HTTP combined with lure keywords or multi-level subdomain")
    elif heur.get("protocol") == "HTTPS" and heur.get("domain") and not ssl_info.get("tls_valid"):
        score += 28
        reasons.append("TLS certificate verification failed")

    if (beh.get("http_status") in (None, 0) or beh.get("bot_blocked_or_evasive")) and has_any_lure:
        score += 14
        reasons.append("Live page unreachable or protected while payload contains lure/verification/payment keywords")

    if beh.get("sparse_or_js_page"):
        score += 26
        reasons.append(
            "Page relies on dynamic scripts or returns minimal static content—hidden lures or post-render traps may not appear in static fetch"
        )

    if beh.get("meta_refresh_detected"):
        score += 26
        reasons.append("Automatic HTML meta-refresh redirect detected on page")

    if gib_subs and (
        beh.get("bot_blocked_or_evasive")
        or dom_age.get("is_newly_registered")
        or int(beh.get("redirect_count") or 0) >= 1
    ):
        score += 22
        reasons.append("Randomized subdomain combined with anti-bot challenge, redirect, or fresh domain signal")

    if beh.get("bot_blocked_or_evasive") and (
        path_ctx.get("has_short_code")
        or path_ctx.get("has_shared_user_path")
        or path_ctx.get("is_scheduling_or_form_host")
    ):
        score += 24
        reasons.append(
            "Anti-bot or Cloudflare challenge blocked inspection on a short/shared link—actual destination could not be verified"
        )

    if beh.get("bot_blocked_or_evasive") and (
        smuggle_params
        or wrap_info.get("has_nested_wrapped_url")
        or path_ctx.get("login_or_lure_tokens")
        or oauth_info.get("is_oauth_or_auth_flow")
        or heur.get("tunnel_or_cloud_host")
        or dom_age.get("is_newly_registered")
    ):
        score += 30
        reasons.append("Scanner blocked or served anti-bot/JS challenge on a wrapped, parameterized, or high-signal link")

    redirs = int(beh.get("redirect_count") or 0)
    if redirs >= 3:
        score += 22
        reasons.append(f"Multiple HTTP redirects ({redirs} hops)")
    elif redirs >= 1 and beh.get("cross_domain_redirect"):
        score += 26
        reasons.append("Cross-domain redirect chain observed")

    has_pwd = bool(beh.get("has_password_field"))
    has_cred_inputs = bool(beh.get("has_credential_inputs"))
    has_file = bool(beh.get("has_file_upload"))
    ext_forms = beh.get("external_form_actions") or []
    susp_forms = beh.get("suspicious_form_actions") or []
    obf_hits = beh.get("script_obfuscation_hits") or []
    hidden_iframes = int(beh.get("hidden_iframes") or 0)
    urgency_hits = beh.get("urgency_keywords_found") or []

    if has_pwd:
        score += 28
        reasons.append("Password input field detected on page")
        if (
            heur.get("risky_tld")
            or heur.get("tunnel_or_cloud_host")
            or heur.get("is_ip_host")
            or len(ext_forms) > 0
            or path_ctx.get("login_or_lure_tokens")
            or path_ctx.get("brand_mismatch_tokens")
            or dom_age.get("is_newly_registered")
            or gib_subs
        ):
            score += 28
            reasons.append("Password field paired with suspicious subdomain/host/domain age, deceptive path, or external form")
    elif has_cred_inputs and (
        heur.get("tunnel_or_cloud_host")
        or heur.get("risky_tld")
        or path_ctx.get("login_or_lure_tokens")
        or gib_subs
    ):
        score += 24
        reasons.append("Credential/account input fields present alongside suspicious host, subdomain, or lure path")

    if has_file and (heur.get("risky_tld") or heur.get("tunnel_or_cloud_host") or len(ext_forms) > 0):
        score += 32
        reasons.append("File upload input on untrusted, tunnel/cloud, or external-form page")

    if ext_forms:
        score += 30
        reasons.append("Form submits data to an external domain")
    if susp_forms and (has_pwd or has_cred_inputs or has_file):
        score += 20
        reasons.append("Credential/sensitive form uses empty/anchor/JS/GET submission behavior")

    if obf_hits:
        score += min(34, len(obf_hits) * 11)
        reasons.append(f"Obfuscation/evasion/redirect scripts: {', '.join(obf_hits[:4])}")

    if hidden_iframes > 0:
        score += min(30, hidden_iframes * 15)
        reasons.append(f"{hidden_iframes} hidden iframe(s) embedded on page")

    combined_txt = f"{text_data or ''} {beh.get('text_snippet') or ''}".lower()
    if len(urgency_hits) >= 2:
        score += 24
        reasons.append("Urgency/verification/login social engineering language detected")
    elif any(
        w in combined_txt
        for w in (
            "otp", "pin", "cvv", "kyc update", "account blocked",
            "pay now", "free skin", "claim reward", "download apk", "panel", "upi"
        )
    ):
        score += 22
        reasons.append("High-pressure credential, OTP, APK, UPI, or reward lure keywords detected")

    dns_info = data.get("sender_dns_forensics") or {}
    if dns_info.get("status") == "checked":
        if not dns_info.get("has_mx"):
            score += 25
            reasons.append("Sender domain has no MX mail records")
        if not dns_info.get("has_spf") and not dns_info.get("has_dmarc"):
            score += 20
            reasons.append("Sender domain lacks SPF and DMARC records")

    email_src = data.get("source_email_forensics") or {}
    e_dns = email_src.get("dns") or {}
    e_age = email_src.get("domain_age") or {}

    if email_src.get("status") == "checked":
        if email_src.get("is_disposable"):
            score += 55
            reasons.append(f"Disposable/temporary email provider detected ({email_src.get('sender_domain')})")

        if email_src.get("is_punycode"):
            score += 48
            reasons.append("Punycode (xn--) lookalike characters in sender domain")

        if email_src.get("free_provider_impersonation"):
            score += 45
            reasons.append(
                f"Public free email ({email_src.get('sender_domain')}) using official/brand-style username ('{email_src.get('local_part')}')"
            )

        if email_src.get("brand_mismatch_in_domain"):
            score += 42
            reasons.append(
                f"Brand keyword ({', '.join(email_src['brand_mismatch_in_domain'])}) spoofed inside sender domain '{email_src.get('sender_domain')}'"
            )

        if email_src.get("risky_tld"):
            score += 32
            reasons.append(f"Sender domain uses high-risk/disposable TLD ('{email_src.get('sender_domain')}')")

        if not e_dns.get("has_mx"):
            score += 35
            reasons.append(f"Sender domain '{email_src.get('sender_domain')}' has no valid MX mail server records")
        if not e_dns.get("has_spf") and not e_dns.get("has_dmarc"):
            score += 24
            reasons.append("Sender domain lacks both SPF and DMARC anti-spoofing records")
        elif not e_dns.get("has_dmarc"):
            score += 12
            reasons.append("Sender domain lacks DMARC policy record")

        if e_age.get("checked") and e_age.get("is_newly_registered"):
            age_d = e_age.get("age_days")
            score += 38 if (age_d is not None and age_d <= 30) else 24
            reasons.append(f"Newly registered sender domain ({age_d} days old, created {e_age.get('created_date')})")

        if email_src.get("lure_in_local") and not email_src.get("is_free_provider"):
            score += 20
            reasons.append(f"Account/verification lure keyword in sender address ({', '.join(email_src['lure_in_local'][:3])})")

        if email_src.get("high_digit_local"):
            score += 15
            reasons.append("Auto-generated numeric pattern in sender username")

    source_risk_flag = bool(
        email_src.get("status") == "checked" and (
            email_src.get("is_disposable")
            or email_src.get("is_punycode")
            or email_src.get("free_provider_impersonation")
            or email_src.get("brand_mismatch_in_domain")
            or email_src.get("risky_tld")
            or not e_dns.get("has_mx")
            or (not e_dns.get("has_spf") and not e_dns.get("has_dmarc"))
            or (e_age.get("checked") and e_age.get("is_newly_registered"))
        )
    )

    body_text_only = (text_data or "").lower()
    body_lure_hits = [
        w for w in (
            "otp", "pin", "cvv", "password", "reset password", "verify account",
            "kyc", "account suspended", "account locked", "urgent", "immediately",
            "invoice", "payment failed", "refund", "claim prize", "lottery",
            "download apk", "click here", "login now", "sign in", "upi"
        )
        if w in body_text_only
    ]
    has_embedded_url_in_body = bool(re.search(r"https?://|www\.", body_text_only))
    body_risk_flag = bool(len(body_lure_hits) >= 2 or (has_embedded_url_in_body and len(body_lure_hits) >= 1))

    if source_risk_flag and not body_risk_flag and body_text_only.strip():
        score += 14
        reasons.append(
            "Sender address carries risk indicators despite benign/neutral email body text"
        )

    if not source_risk_flag and body_risk_flag:
        score += 24
        reasons.append(
            f"Email body contains high-risk social engineering/lure cues ({', '.join(body_lure_hits[:4])}) even though sender domain appears normal"
        )

    final_score = max(0, min(100, int(score)))
    if not reasons:
        reasons.append("No shortener/wrapper/cloak anomalies, APK/cheat/UPI lures, shared-path risks, sender anomalies, structural flaws, or live-page threats observed")
    return final_score, reasons


def _detect_visual_threat_cues_from_text(text_blob: str) -> tuple[list[str], int]:
    low = (text_blob or "").lower()
    high_hits = [tok for tok in HIGH_RISK_VISUAL_TOKENS if tok in low]
    med_hits = [tok for tok in MEDIUM_HIGH_VISUAL_TOKENS if tok in low]
    all_hits = high_hits + [m for m in med_hits if m not in high_hits]

    if high_hits:
        return all_hits, 72
    if med_hits:
        return all_hits, 54
    return [], 0


def parse_ai_json(raw_text: str, deterministic_score: int, is_image: bool = False) -> dict:
    cleaned = (raw_text or "").strip()
    if "```" in cleaned:
        m = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if m:
            cleaned = m.group(0)
    parsed = json.loads(cleaned)

    ai_raw = parsed.get("risk_score", deterministic_score)
    try:
        ai_score = max(0, min(100, int(float(ai_raw))))
    except Exception:
        ai_score = deterministic_score

    combined_narrative = " ".join([
        str(parsed.get("what_was_detected") or ""),
        str(parsed.get("why_suspicious") or ""),
        str(parsed.get("how_affects_user") or ""),
        str(parsed.get("evidence") or "")
    ])
    visual_cues, cue_floor = _detect_visual_threat_cues_from_text(combined_narrative)

    if visual_cues:
        final_score = max(
            deterministic_score,
            cue_floor,
            ai_score,
            int(round(0.35 * deterministic_score + 0.65 * ai_score))
        )
    elif is_image and ai_score > 30:
        final_score = max(deterministic_score, ai_score)
    else:
        final_score = max(deterministic_score, int(round(0.68 * deterministic_score + 0.32 * ai_score)))

    final_score = max(0, min(100, final_score))
    tier = get_tier(final_score)

    steps = parsed.get("how_to_stay_safe")
    if not isinstance(steps, list) or not steps:
        steps = [
            "Do not execute files, enter credentials/OTPs, or click links from unverified sources.",
            "Verify the file, command, or sender independently through a trusted and official source."
        ]

    return {
        "risk_score": final_score,
        "classification": tier,
        "what_was_detected": str(
            parsed.get("what_was_detected")
            or "Target/sender/image analyzed for authentication, domain age, brand spoofing, shortener/wrapper deception, visual artifacts, and threat signals."
        ).strip(),
        "why_suspicious": str(
            parsed.get("why_suspicious")
            or "Evaluated source signals, domain reputation, shortener/wrapped targets, visual cues, and structural/behavioral indicators."
        ).strip(),
        "how_affects_user": str(
            parsed.get("how_affects_user")
            or "Assess spoofing, phishing, credential theft, or malware risk before trusting or responding."
        ).strip(),
        "evidence": str(parsed.get("evidence") or f"Computed Risk Score: {final_score}/100").strip(),
        "how_to_stay_safe": [str(s).strip() for s in steps[:3] if str(s).strip()]
    }


def _call_gemini_models(models: list[str], contents: list) -> str | None:
    if not gemini_client:
        return None
    for model_name in models:
        try:
            res = gemini_client.models.generate_content(
                model=model_name,
                contents=contents
            )
            raw_txt = getattr(res, "text", None)
            if raw_txt and raw_txt.strip():
                return raw_txt
        except Exception as exc:
            err_str = str(exc)
            if "404" in err_str or "NOT_FOUND" in err_str:
                print(f"[ScamSense Model Unavailable:{model_name}] Skipping deprecated/unavailable model.")
            else:
                print(f"[ScamSense Gemini Error:{model_name}] {exc}")
            continue
    return None


def run_ai_pipeline(prompt: str, deterministic_score: int, image_bytes: bytes = None):
    if image_bytes:
        image_prompt = (
            prompt
            + "\n\nSTRICT IMAGE & QR FORENSICS RULE: Inspect ALL visible text, QR codes/barcodes/URIs, filenames, extensions, "
            "terminal/console commands, URLs, payment prompts, and UI elements carefully.\n"
            "- If the image contains a QR code or tricky/obscured visual/text payload, attempt to read/extract its exact text/URL/UPI/redirect "
            "and evaluate hidden destinations, shorteners, payment lures, or suspicious parameters.\n"
            "- If the image clearly shows executable/script/payload files (.exe, .apk, .bat, .ps1, .vbs, .scr, .jar), "
            "payloads/shellcode/byte arrays, exploit/bypass tools, reverse/bind shells, credential/OTP/UPI lures, or suspicious "
            "command/file-hosting activity, DO NOT classify as SAFE. Assign SUSPICIOUS (45-60) or HIGH RISK (65-95) and explicitly state "
            "the exact filenames, commands, QR contents, or threat indicators seen in the image.\n"
            "- Only assign SAFE (0-25) when the image is clearly benign with zero executables, payloads, exploits, lures, or suspicious commands."
        )
        try:
            prepared_img = _prepare_image_for_vision(image_bytes)
        except Exception as exc:
            print(f"[ScamSense Vision Prep Error] {exc}")
            return None

        raw_txt = _call_gemini_models(VISION_MODELS, [image_prompt, prepared_img])
        if raw_txt:
            try:
                return parse_ai_json(raw_txt, deterministic_score, is_image=True)
            except Exception as exc:
                print(f"[ScamSense Vision JSON Parse Error] {exc}")
        return None

    if GROQ_KEY:
        for gm in ["llama-3.3-70b-versatile", "llama-3.1-8b-instant"]:
            try:
                r = requests.post(
                    "[https://api.groq.com/openai/v1/chat/completions](https://api.groq.com/openai/v1/chat/completions)",
                    headers={
                        "Authorization": f"Bearer {GROQ_KEY}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "model": gm,
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.0,
                        "response_format": {"type": "json_object"}
                    },
                    timeout=8
                )
                if r.status_code == 200:
                    choices = r.json().get("choices") or []
                    if choices:
                        content = (choices[0].get("message") or {}).get("content")
                        if content:
                            return parse_ai_json(content, deterministic_score, is_image=False)
            except Exception:
                continue

    if OPENROUTER_KEY:
        for orm in ["meta-llama/llama-3.3-70b-instruct:free", "google/gemma-3-27b-it:free"]:
            try:
                r = requests.post(
                    "[https://openrouter.ai/api/v1/chat/completions](https://openrouter.ai/api/v1/chat/completions)",
                    headers={
                        "Authorization": f"Bearer {OPENROUTER_KEY}",
                        "Content-Type": "application/json"
                    },
                    json={
                        "model": orm,
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.0
                    },
                    timeout=8
                )
                if r.status_code == 200:
                    choices = r.json().get("choices") or []
                    if choices:
                        content = (choices[0].get("message") or {}).get("content")
                        if content:
                            return parse_ai_json(content, deterministic_score, is_image=False)
            except Exception:
                continue

    raw_txt = _call_gemini_models(TEXT_GEMINI_MODELS, [prompt])
    if raw_txt:
        try:
            return parse_ai_json(raw_txt, deterministic_score, is_image=False)
        except Exception as exc:
            print(f"[ScamSense Text JSON Parse Error] {exc}")

    return None


def fallback_forensics(content_type: str, text_data: str, intel: dict, score: int, reasons: list[str], is_image: bool = False) -> dict:
    if is_image and score < 45:
        score = 45
        reasons = list(reasons) + [
            "Visual model response was unavailable—uploaded image marked SUSPICIOUS pending manual or verified inspection of files, QR/links, commands, and lures"
        ]

    tier = get_tier(score)
    email_src = (intel or {}).get("source_email_forensics") or {}

    if email_src.get("status") == "checked":
        sender_addr = email_src.get("email") or _extract_email_from_text(text_data) or "Unknown Sender"
        s_dom = email_src.get("sender_domain") or "N/A"
        e_dns = email_src.get("dns") or {}
        e_age = email_src.get("domain_age") or {}
        age_str = f"{e_age.get('age_days')} days" if e_age.get("age_days") is not None else "Unknown"

        if tier == "SAFE":
            what_detected = (
                f"Inspected source email address '{sender_addr}' and body on domain '{s_dom}' (domain age: {age_str}; "
                f"MX: {e_dns.get('has_mx')}, SPF: {e_dns.get('has_spf')}, DMARC: {e_dns.get('has_dmarc')})."
            )
            why_text = (
                "No disposable mail provider, lookalike/Punycode domain, brand spoofing, high-risk TLD, "
                "sender authentication anomalies, or high-pressure body lures were detected."
            )
            impact_text = (
                "Both sender and message cues look low-risk right now, though you should still stay cautious if asked for OTPs, passwords, or unexpected links."
            )
            evidence_text = (
                f"Sender: {sender_addr} | Domain: {s_dom} | Age: {age_str} | "
                f"MX/SPF/DMARC: {e_dns.get('has_mx')}/{e_dns.get('has_spf')}/{e_dns.get('has_dmarc')} | Score: {score}/100"
            )
            safe_steps = [
                "The sender and message currently look normal, but never share OTPs, passwords, or payment details from unexpected prompts.",
                "If anything feels unusual, verify directly through the official website or app rather than trusting email prompts alone."
            ]
        else:
            what_detected = (
                f"Email analysis of sender '{sender_addr}' (domain '{s_dom}', age: {age_str}) and message body flagged risk signals "
                f"(MX: {e_dns.get('has_mx')}, SPF: {e_dns.get('has_spf')}, DMARC: {e_dns.get('has_dmarc')})."
            )
            why_text = (
                f"{'; '.join(reasons)}. Attackers may use a risky or spoofed sender with neutral body text, "
                "or use a normal-looking sender alongside urgent credential/OTP/link lures in the body."
            )
            impact_text = (
                "High risk of phishing, spoofing, credential theft, account takeover, or financial fraud if you trust, reply to, or click links in this email."
            )
            evidence_text = (
                f"Score: {score}/100 | Sender: {sender_addr} | Domain: {s_dom} | Age: {age_str} | "
                f"Disposable: {email_src.get('is_disposable')} | Free Impersonation: {email_src.get('free_provider_impersonation')}"
            )
            safe_steps = [
                "Do not reply, click links, download attachments, or share credentials/OTPs based on this email.",
                "Treat it as untrusted and verify any request independently through the official service channel."
            ]

        return {
            "risk_score": score,
            "classification": tier,
            "what_was_detected": what_detected,
            "why_suspicious": why_text,
            "how_affects_user": impact_text,
            "evidence": evidence_text,
            "how_to_stay_safe": safe_steps
        }

    report = intel if "behaviour" in intel else next(iter(intel.get("embedded_urls_intel") or []), {})
    heur = report.get("heuristics") or {}
    beh = report.get("behaviour") or {}
    ssl_info = heur.get("ssl") or {}
    path_ctx = heur.get("path_context") or {}
    dom_age = heur.get("domain_age") or {}

    domain = heur.get("domain") or ("Uploaded Image" if is_image else "Target Payload")
    proto = heur.get("protocol") or "N/A"
    final_url = beh.get("final_url") or text_data or "N/A"
    title = beh.get("title") or ("Image / QR / Screenshot Artifact" if is_image else "Protected / JS-rendered / wrapped page")
    redirects = int(beh.get("redirect_count") or 0)
    tls_ok = ssl_info.get("tls_valid")
    age_str = f"{dom_age.get('age_days')} days" if dom_age.get("age_days") is not None else "Unknown"

    if tier == "SAFE":
        what_detected = (
            f"Inspected {content_type} targeting '{domain}' ({proto}, age: {age_str}) with {redirects} redirect(s); "
            f"page title reported as '{title}'."
        )
        why_text = (
            f"No URL shortener masking, wrapped/nested external destinations, APK/mod/cheat/UPI lures, deceptive login/OAuth paths, "
            f"gibberish subdomains, fresh-domain red flags, credential forms, or obfuscated scripts were observed. "
            f"{'HTTPS TLS certificate check succeeded.' if proto == 'HTTPS' and tls_ok else 'Observed transport and structure appear normal.'}"
        )
        impact_text = (
            "Low immediate threat based on behavioral, wrapper, and structural checks. "
            "Always verify domain spelling and official sources before downloading files or entering credentials."
        )
        evidence_text = f"Domain: {domain} | Age: {age_str} | Protocol: {proto} | TLS: {tls_ok} | Risk Score: {score}/100"
        safe_steps = [
            "This link currently looks clean, so you can browse normally—just double-check the website spelling in your browser bar before typing any password.",
            "Never share your OTP, PIN, or password or install unverified APK files if any page asks for urgent action."
        ]
    else:
        what_detected = (
            f"Shield inspection of {content_type} targeting '{domain}' ({proto}, age: {age_str}) "
            f"flagged shortener/APK/lure, shared-path, structural, subdomain/path, wrapper, visual/QR/image, or live-page risk signals (HTTP: {beh.get('http_status') or 'Blocked/Timeout'}, redirects: {redirects})."
        )
        why_text = (
            f"{'; '.join(reasons)}. Attackers frequently hide phishing, payload/executable files, payment/UPI lures, or scam destinations behind QR codes, URL shorteners, legitimate-looking domains, "
            f"user-created/shared paths, randomized subdomains, wrapped links, or unverified image/terminal content."
        )
        impact_text = (
            "High risk of malware/spyware infection, credential theft, session hijacking, account takeover, financial/UPI fraud, or deceptive redirection "
            "if you trust unverified QR codes, files, payloads, or links blindly."
        )
        evidence_text = (
            f"Score: {score}/100 | Host: {domain} | Shortener: {path_ctx.get('is_url_shortener')} | "
            f"Shared Path: {path_ctx.get('has_shared_user_path')} | Final URL: {final_url}"
        )
        safe_steps = [
            "Stop and do NOT pay, scan/open unfamiliar QR links, execute/download unfamiliar files, or share sensitive details from unverified sources.",
            "Verify the destination, QR payload, or screenshot context carefully through official channels before proceeding."
        ]

    return {
        "risk_score": score,
        "classification": tier,
        "what_was_detected": what_detected,
        "why_suspicious": why_text,
        "how_affects_user": impact_text,
        "evidence": evidence_text,
        "how_to_stay_safe": safe_steps
    }


def _cleanup_cache():
    now = time.time()
    expired = [k for k, (ts, _) in RESULT_CACHE.items() if now - ts > CACHE_TTL_SECONDS]
    for k in expired:
        RESULT_CACHE.pop(k, None)
    if len(RESULT_CACHE) > MAX_CACHE_ITEMS:
        oldest_keys = sorted(RESULT_CACHE.keys(), key=lambda k: RESULT_CACHE[k][0])[: len(RESULT_CACHE) - MAX_CACHE_ITEMS]
        for k in oldest_keys:
            RESULT_CACHE.pop(k, None)


def analyze_threat(content_type: str, text_data: str = "", image_bytes: bytes = None, extra_intel: dict = None) -> dict:
    _cleanup_cache()
    intel = build_and_enrich_intel(content_type, text_data, extra_intel)
    img_hash = hashlib.sha256(image_bytes).hexdigest() if image_bytes else "no_img"
    cache_key = hashlib.sha256(
        f"v6.3:{content_type}:{text_data}:{img_hash}:{json.dumps(intel, sort_keys=True, default=str)}".encode()
    ).hexdigest()

    cached = RESULT_CACHE.get(cache_key)
    if cached and (time.time() - cached[0]) <= CACHE_TTL_SECONDS:
        return cached[1]

    det_score, reasons = compute_behavioral_score(content_type, text_data, intel)
    if image_bytes and det_score < 20:
        det_score = 20

    compact_intel = json.dumps(intel, default=str)[:6000]

    prompt = f"""
You are a Principal Digital Forensics & Anti-Phishing Analyst for ScamSense.
Perform a strict, zero-trust forensic analysis using ONLY the observed telemetry, source email address forensics (MX/SPF/DMARC, domain age, disposable/free-provider impersonation, brand/Punycode spoofing), body content/lures/links/QR payloads, URL shortener/APK/cheat/mod/UPI lure indicators, shared/user-generated path checks, TLD-independent subdomain/path checks, wrapper/cloak inspection, RDAP domain age, URL path/query/OAuth inspection, form/script/meta-refresh/redirect/bot-challenge behavior, image/QR/screenshot visual cues, and user input.
Evaluate BOTH sender and body independently and together: a risky sender with neutral body text is still risky, and a normal-looking sender with phishing/OTP/urgency/UPI/malicious links in the body is also risky.
Do not invent facts not present in the telemetry, and do not mention internal AI model names.

Content Type: {content_type}
User Input: {(text_data or "")[:1500]}
Computed Baseline Score: {det_score}/100
Observed Signals: {reasons}
Telemetry JSON: {compact_intel}

Strict Tiers: 0-30 = SAFE, 31-60 = SUSPICIOUS, 61-100 = HIGH RISK.
Return ONLY valid JSON:
{{
    "risk_score": <integer 0-100 consistent with observed evidence>,
    "classification": "<SAFE HIGH RISK SUSPICIOUS |>",
    "what_was_detected": "<2-3 clear sentences detailing the source email/outer/short/QR target, DNS/domain age, body text/lures, shared/user path, APK/lure/UPI or subdomain/path anomalies, wrapped/encoded elements, visual/QR/screenshot elements, and behavior>",
    "why_suspicious": "<3-4 clear sentences explaining concrete signals from sender, body, QR/image/command content, or both, and how attackers spoof senders or hide traps behind QR codes, shorteners, legitimate shells, executables, or dynamic pages>",
    "how_affects_user": "<2-3 clear sentences on real-world impact to device security, credentials, accounts, funds, or data>",
    "evidence": "<Concise MX/SPF/DMARC, age, body-lures, qr/shortener/shared-path/apk/cheat/upi/gibberish/wrapper/params/path/visual-cues, redirects/scripts, sender/domain, technical telemetry>",
    "how_to_stay_safe": [
        "<Clear, plain-English instruction for a non-technical everyday user explaining what NOT to do right now and why>",
        "<Simple, step-by-step safe alternative action they should take instead>"
    ]
}}
"""

    ai_result = run_ai_pipeline(prompt, det_score, image_bytes=image_bytes)
    final_result = ai_result or fallback_forensics(
        content_type, text_data, intel, det_score, reasons, is_image=bool(image_bytes)
    )

    RESULT_CACHE[cache_key] = (time.time(), final_result)
    return final_result
