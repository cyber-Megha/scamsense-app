from __future__ import annotations

import base64
import ipaddress
import math
import os
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timezone
from urllib.parse import parse_qs, unquote, urlparse

import dns.resolver
import requests
from bs4 import BeautifulSoup

try:
    from playwright.sync_api import sync_playwright  # type: ignore
except Exception:
    sync_playwright = None

VT_API_KEY = (os.getenv("VIRUSTOTAL_API_KEY") or "").strip()
GSB_API_KEY = (os.getenv("SAFE_BROWSING_API_KEY") or os.getenv("GSB_API_KEY") or "").strip()

PLAYWRIGHT_TIMEOUT_MS = 3200
MAX_PLAYWRIGHT_SECONDS = 3.8
_INTEL_POOL = ThreadPoolExecutor(max_workers=6)

RISKY_TLDS = (
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".cfd", ".sbs",
    ".icu", ".click", ".work", ".zip", ".mov", ".rest", ".cam", ".pw", ".cc", ".buzz"
)
TUNNEL_AND_CLOUD_HOSTS = (
    "ngrok", "ngrok-free", "trycloudflare", "loclx", "serveo", "localtunnel",
    "pages.dev", "workers.dev", "supabase.co", "herokuapp.com", "000webhostapp.com",
    "vercel.app", "netlify.app", "firebaseapp.com", "web.app", "duckdns.org",
    "glitch.me", "replit.dev"
)
SCHEDULING_AND_FORM_HOSTS = (
    "calendly.com", "cal.com", "savvycal.com", "hubspot.com", "typeform.com",
    "jotform.com", "tally.so", "forms.gle", "docs.google.com", "calendly"
)
UGC_OR_PROFILE_HOSTS = (
    "cake.me", "notion.site", "medium.com", "substack.com", "sites.google.com",
    "docs.google.com", "weebly.com", "wixsite.com", "blogspot.com", "wordpress.com",
    "github.io", "canva.site", "linktr.ee", "bio.link"
)
URL_SHORTENER_HOSTS = (
    "ln.run", "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "adf.ly", "cutt.ly", "rb.gy", "shorturl.at",
    "tiny.cc", "soo.gd", "clck.ru", "v.gd", "tr.im", "rebrand.ly"
)
DISPOSABLE_EMAIL_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "tempmail.com", "10minutemail.com",
    "yopmail.com", "trashmail.com", "sharklasers.com", "getnada.com",
    "dispostable.com", "temp-mail.org", "fakeinbox.com", "maildrop.cc"
}
FREE_PUBLIC_PROVIDERS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "aol.com", "proton.me", "protonmail.com", "rediffmail.com"
}
LOGIN_LURE_TOKENS = (
    "login", "signin", "sign-in", "log-in", "webmail", "mail-login", "att-mail",
    "verify", "verification", "password", "reset", "auth", "oauth", "account",
    "billing", "invoice", "update-kyc", "kyc", "unlock", "security-check",
    "wallet", "claim", "trade", "session", "confirm", "recover", "portal"
)
APK_CHEAT_LURE_TOKENS = (
    "apk", "panel", "mod", "cheat", "cheats", "hack", "hacks", "aimbot",
    "headshot", "bypass", "crack", "cracked", "keygen", "injector", "script",
    "freefire", "pubg", "bgmi", "diamond", "diamonds", "uc", "robux"
)
BRAND_IMPERSONATION_TOKENS = (
    "microsoft", "office365", "outlook", "onedrive", "sharepoint", "google",
    "gmail", "apple", "icloud", "amazon", "netflix", "paypal", "facebook",
    "instagram", "whatsapp", "bank", "sbi", "hdfc", "icici", "att", "steam", "binance"
)
SMUGGLE_AND_TRACK_PARAMS = (
    "referrer", "af_tranid", "click_id", "clickid", "subid", "aff_id", "pid",
    "redirect_uri", "redirect_url", "next", "url", "dest", "destination",
    "return_to", "continue", "goto", "token", "sid", "state", "code", "link", "to"
)
URGENCY_WORDS = (
    "urgent", "immediately", "suspended", "verify your account", "kyc", "otp",
    "password", "reset", "locked", "unauthorized", "refund", "prize", "won",
    "invoice", "legal notice", "aadhaar", "pan", "cpf", "cnpj", "ssn", "card",
    "confirm identity", "session expired", "sign in", "log in", "enter code",
    "download apk", "free diamonds", "headshot", "aimbot", "panel"
)
COMMON_BENIGN_SUBDOMAINS = {
    "www", "mail", "webmail", "login", "signin", "auth", "accounts", "account",
    "admin", "portal", "api", "cdn", "static", "assets", "img", "images",
    "media", "blog", "news", "shop", "store", "support", "help", "docs",
    "dev", "staging", "test", "app", "m", "mobile", "cloud", "vpn", "sso"
}


def calc_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    length = len(s)
    return round(-sum((n / length) * math.log2(n / length) for n in freq.values()), 2)


def is_gibberish_label(label: str) -> bool:
    s = (label or "").strip().lower()
    if len(s) < 6 or s in COMMON_BENIGN_SUBDOMAINS:
        return False
    alpha_only = re.sub(r"[^a-z]", "", s)
    if len(alpha_only) < 5:
        return False
    vowels = sum(1 for c in alpha_only if c in "aeiou")
    consonant_runs = len(re.findall(r"[bcdfghjklmnpqrstvwxyz]{4,}", alpha_only))
    has_mixed_alnum = bool(re.search(r"[a-z]", s) and re.search(r"[0-9]", s)) and len(s) >= 7
    low_vowel_ratio = vowels <= max(1, len(alpha_only) // 4)
    high_label_entropy = calc_entropy(s) >= 2.75
    return (
        (high_label_entropy and low_vowel_ratio)
        or consonant_runs >= 1
        or (has_mixed_alnum and high_label_entropy)
    )


def is_ip_address(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


def _is_blocked_local_or_private_host(host: str) -> bool:
    h = (host or "").strip().lower().strip(".")
    if not h or h in {"localhost", "localhost.localdomain"} or h.endswith(".local"):
        return True
    try:
        ip_obj = ipaddress.ip_address(h)
        return bool(
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        )
    except ValueError:
        return False


def _root_domain_from_host(host: str) -> str:
    h = (host or "").strip().lower().strip(".")
    if is_ip_address(h) or not h:
        return h
    parts = [p for p in h.split(".") if p]
    if len(parts) >= 3 and parts[-2] in {"com", "net", "org", "gov", "edu", "co", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else h


def get_domain_age_rdap(root_domain: str) -> dict:
    info = {"checked": False, "age_days": None, "created_date": None, "is_newly_registered": False}
    if not root_domain or is_ip_address(root_domain) or _is_blocked_local_or_private_host(root_domain):
        return info
    try:
        r = requests.get(
            f"https://rdap.org/domain/{root_domain}",
            timeout=2.0,
            headers={"Accept": "application/rdap+json"},
        )
        if r.status_code == 200:
            data = r.json() or {}
            for ev in data.get("events") or []:
                if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                    raw_dt = ev["eventDate"].replace("Z", "+00:00")
                    created = datetime.fromisoformat(raw_dt)
                    age_days = max(0, (datetime.now(timezone.utc) - created).days)
                    info["checked"] = True
                    info["age_days"] = age_days
                    info["created_date"] = created.strftime("%Y-%m-%d")
                    info["is_newly_registered"] = age_days <= 90
                    break
    except Exception:
        pass
    return info


def get_ssl_info(domain: str, port: int = 443) -> dict:
    info = {"tls_valid": False, "issuer": None, "not_after": None}
    if not domain or is_ip_address(domain) or _is_blocked_local_or_private_host(domain):
        return info
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=2.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                info["tls_valid"] = True
                info["not_after"] = cert.get("notAfter")
                for tup in cert.get("issuer", ()):
                    for k, v in tup:
                        if k == "organizationName":
                            info["issuer"] = v
                            break
    except Exception:
        pass
    return info


def inspect_wrapper_and_cloak(target_url: str, host: str) -> dict:
    once = unquote(target_url or "")
    twice = unquote(once)
    parsed = urlparse(target_url)
    qs = parse_qs(parsed.query)

    nested_urls = []
    decoded_b64_urls = []

    for _, vals in qs.items():
        for v in vals:
            u1 = unquote(v)
            u2 = unquote(u1)
            for candidate in (v, u1, u2):
                if "http://" in candidate.lower() or "https://" in candidate.lower():
                    nested_urls.append(candidate[:160])
                cleaned_b64 = re.sub(r"[^A-Za-z0-9+/=_-]", "", candidate)
                if len(cleaned_b64) >= 16:
                    try:
                        padded = cleaned_b64.replace("-", "+").replace("_", "/")
                        padded += "=" * ((4 - len(padded) % 4) % 4)
                        dec = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
                        if any(tok in dec.lower() for tok in ("http://", "https://", "login", "signin", "verify", "oauth", "redirect")):
                            decoded_b64_urls.append(dec[:140])
                    except Exception:
                        pass

    path_and_frag = f"{parsed.path or ''}#{parsed.fragment or ''}"
    for m in re.findall(r"https?://[^\s\"'<>]+", unquote(path_and_frag), flags=re.IGNORECASE):
        nested_urls.append(m[:160])

    external_wrapped_hosts = []
    host_root = _root_domain_from_host(host)
    for nu in nested_urls + decoded_b64_urls:
        nh = (urlparse(nu).hostname or "").lower()
        if nh and host_root and _root_domain_from_host(nh) != host_root:
            external_wrapped_hosts.append(nh)

    double_encoded = (twice != once) and ("%" in once)

    return {
        "has_nested_wrapped_url": bool(nested_urls or decoded_b64_urls),
        "nested_urls_found": nested_urls[:4],
        "decoded_base64_lures": decoded_b64_urls[:3],
        "external_wrapped_hosts": list(dict.fromkeys(external_wrapped_hosts))[:4],
        "double_encoded_url": double_encoded,
        "has_fragment_payload": bool(parsed.fragment and len(parsed.fragment) > 8),
    }


def inspect_oauth_and_params(target_url: str, host: str) -> dict:
    parsed = urlparse(target_url)
    qs = parse_qs(parsed.query)
    lower_url = target_url.lower()
    query_lower = (parsed.query or "").lower()

    is_oauth = any(k in lower_url for k in ("/oauth2/", "/authorize", "client_id=", "response_type="))
    redirect_targets = []
    for key in (
        "redirect_uri", "redirect_url", "next", "url", "dest", "destination",
        "return_to", "continue", "r", "target", "goto", "referrer", "link", "to"
    ):
        for val in qs.get(key, []):
            redirect_targets.append(unquote(val))

    external_redirects = []
    suspicious_param_values = []
    host_root = _root_domain_from_host(host)
    for rt in redirect_targets:
        rt_lower = rt.lower()
        if rt_lower.startswith(("javascript:", "data:", "vbscript:")):
            suspicious_param_values.append(rt[:120])
            continue
        rt_host = (urlparse(rt).hostname or "").lower()
        if rt_host and host_root and _root_domain_from_host(rt_host) != host_root:
            external_redirects.append(rt[:160])

    scopes_raw = " ".join(qs.get("scope", [])).lower()
    risky_scopes = [
        s for s in (
            "mail.read", "mail.send", "mail.readwrite", "files.read", "files.readwrite",
            "offline_access", "user.readwrite", "contacts.read", "mailboxsettings"
        )
        if s in scopes_raw
    ]

    smuggle_hits = [p for p in SMUGGLE_AND_TRACK_PARAMS if p in query_lower]
    has_base64_blob = bool(re.search(r"(?:[A-Za-z0-9+/]{20,}(?:==|=|%3D%3D|%3D))", parsed.query or ""))

    return {
        "is_oauth_or_auth_flow": is_oauth,
        "has_truncated_ellipsis": "..." in target_url or "…" in target_url,
        "external_redirect_params": external_redirects,
        "suspicious_param_values": suspicious_param_values,
        "risky_oauth_scopes": risky_scopes,
        "smuggle_or_affiliate_params": smuggle_hits,
        "has_base64_query_blob": has_base64_blob,
        "query_param_count": len(qs),
    }


def inspect_path_and_deception(target_url: str, host: str, root_dom: str) -> dict:
    parsed = urlparse(target_url)
    path_str = (parsed.path or "").lower()
    query_str = (parsed.query or "").lower()
    host_path_q = f"{host} {path_str} {query_str}"

    lure_hits = [tok for tok in LOGIN_LURE_TOKENS if tok in host_path_q]
    apk_cheat_hits = [tok for tok in APK_CHEAT_LURE_TOKENS if tok in host_path_q]

    is_ugc_host = any(h in host for h in UGC_OR_PROFILE_HOSTS)
    is_tunnel_or_cloud = any(h in host for h in TUNNEL_AND_CLOUD_HOSTS)
    is_scheduling_or_form = any(h in host for h in SCHEDULING_AND_FORM_HOSTS)
    is_shortener = any(h == host or host.endswith("." + h) for h in URL_SHORTENER_HOSTS)

    path_segments = [seg for seg in path_str.split("/") if seg]
    has_shared_user_path = bool((is_scheduling_or_form or is_ugc_host) and len(path_segments) >= 1)
    has_short_code = bool(is_shortener and len(path_segments) >= 1)

    brand_hits = [
        b for b in BRAND_IMPERSONATION_TOKENS
        if (b in host or b in path_str) and (b not in root_dom)
    ]

    has_double_dash_trick = "--" in host or "---" in path_str
    encoded_percent_count = len(re.findall(r"%[0-9a-fA-F]{2}", target_url))
    gibberish_path_segments = [seg for seg in path_segments if is_gibberish_label(seg)]

    return {
        "login_or_lure_tokens": lure_hits[:6],
        "apk_or_cheat_lure_tokens": apk_cheat_hits[:6],
        "is_ugc_or_profile_host": is_ugc_host,
        "is_tunnel_or_cloud_host": is_tunnel_or_cloud,
        "is_scheduling_or_form_host": is_scheduling_or_form,
        "is_url_shortener": is_shortener,
        "has_short_code": has_short_code,
        "has_shared_user_path": has_shared_user_path,
        "lure_on_ugc_or_profile_path": bool(lure_hits and is_ugc_host),
        "lure_on_tunnel_or_cloud_host": bool(lure_hits and is_tunnel_or_cloud),
        "brand_mismatch_tokens": brand_hits[:5],
        "has_double_dash_trick": has_double_dash_trick,
        "encoded_percent_count": encoded_percent_count,
        "gibberish_path_segments": gibberish_path_segments[:4],
    }


def _request_with_https_fallback(url: str, headers: dict) -> requests.Response:
    try:
        return requests.get(url, headers=headers, timeout=2.5, allow_redirects=True)
    except requests.exceptions.SSLError:
        if url.startswith("https://"):
            http_alt = "http://" + url[len("https://"):]
            return requests.get(http_alt, headers=headers, timeout=2.5, allow_redirects=True)
        raise


def _should_run_playwright_layer2(target_url: str, root_dom: str, behaviour: dict) -> bool:
    """Smart trigger: skip normal/clean pages for speed; run Playwright only on suspicious/JS/redirect/lure cues."""
    if sync_playwright is None:
        return False
    host = (urlparse(target_url).hostname or "").lower()
    if _is_blocked_local_or_private_host(host):
        return False

    is_shortener = any(h == host or host.endswith("." + h) for h in URL_SHORTENER_HOSTS)
    is_tunnel = any(h in host for h in TUNNEL_AND_CLOUD_HOSTS)
    has_lure = any(tok in target_url.lower() for tok in LOGIN_LURE_TOKENS + APK_CHEAT_LURE_TOKENS)

    return bool(
        behaviour.get("sparse_or_js_page")
        or behaviour.get("redirect_count", 0) >= 1
        or behaviour.get("cross_domain_redirect")
        or behaviour.get("meta_refresh_detected")
        or behaviour.get("external_form_actions")
        or behaviour.get("suspicious_form_actions")
        or behaviour.get("hidden_iframes", 0) >= 1
        or is_shortener
        or is_tunnel
        or has_lure
    )


def _run_playwright_dynamic_check(target_url: str, root_dom: str, base_behaviour: dict) -> dict:
    """Layer 2 dynamic browser inspection with strict timeout & safe fallback."""
    t0 = time.monotonic()
    updated = dict(base_behaviour)
    updated["dynamic_layer"] = "skipped_or_unavailable"
    if sync_playwright is None:
        return updated

    external_net_hosts: set[str] = set()
    auto_download_seen = False

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
                ignore_https_errors=True,
            )
            page = context.new_page()
            page.set_default_timeout(PLAYWRIGHT_TIMEOUT_MS)

            def _route_handler(route):
                req_url = route.request.url or ""
                rtype = route.request.resource_type
                if rtype in ("image", "media", "font"):
                    try:
                        route.abort()
                    except Exception:
                        pass
                    return
                r_host = (urlparse(req_url).hostname or "").lower()
                if r_host and not _is_blocked_local_or_private_host(r_host):
                    if root_dom and _root_domain_from_host(r_host) != root_dom:
                        external_net_hosts.add(r_host)
                try:
                    route.continue_()
                except Exception:
                    pass

            def _on_download(_dl):
                nonlocal auto_download_seen
                auto_download_seen = True

            page.route("**/*", _route_handler)
            page.on("download", _on_download)

            resp = page.goto(target_url, wait_until="domcontentloaded", timeout=PLAYWRIGHT_TIMEOUT_MS)
            try:
                page.wait_for_timeout(800)
            except Exception:
                pass

            final_u = page.url or base_behaviour.get("final_url") or target_url
            updated["final_url"] = final_u
            if resp is not None:
                try:
                    updated["http_status"] = resp.status
                except Exception:
                    pass

            final_host = (urlparse(final_u).hostname or "").lower()
            final_root = _root_domain_from_host(final_host)
            if root_dom and final_root and root_dom != final_root:
                updated["cross_domain_redirect"] = True

            try:
                title_txt = (page.title() or "").strip()[:100]
                if title_txt:
                    updated["title"] = title_txt
            except Exception:
                pass

            try:
                body_txt = re.sub(r"\s+", " ", (page.inner_text("body") or "")).strip()
                if body_txt:
                    updated["text_snippet"] = body_txt[:1500]
                    updated["sparse_or_js_page"] = len(body_txt) < 80
            except Exception:
                pass

            try:
                dom_info = page.evaluate(
                    """() => {
                        const forms = Array.from(document.querySelectorAll('form'));
                        const extActions = [];
                        for (const f of forms) {
                            const act = (f.getAttribute('action') || '').trim();
                            if (act.startsWith('http://') || act.startsWith('https://')) {
                                extActions.push(act.slice(0, 120));
                            }
                        }
                        const hasPwd = Boolean(document.querySelector('input[type="password"]'));
                        const iframes = Array.from(document.querySelectorAll('iframe'));
                        let hiddenIf = 0;
                        for (const fr of iframes) {
                            const st = (fr.getAttribute('style') || '').toLowerCase().replace(/\\s+/g, '');
                            const w = String(fr.getAttribute('width') || '');
                            const h = String(fr.getAttribute('height') || '');
                            if (st.includes('display:none') || st.includes('visibility:hidden') || st.includes('opacity:0') || w === '0' || h === '0') {
                                hiddenIf += 1;
                            }
                        }
                        return { extActions, hasPwd, hiddenIf };
                    }"""
                ) or {}
                if dom_info.get("extActions"):
                    merged_ext = list(dict.fromkeys((updated.get("external_form_actions") or []) + dom_info["extActions"]))
                    updated["external_form_actions"] = merged_ext[:6]
                if dom_info.get("hasPwd"):
                    updated["has_password_field"] = True
                    updated["has_credential_inputs"] = True
                if int(dom_info.get("hiddenIf") or 0) > int(updated.get("hidden_iframes") or 0):
                    updated["hidden_iframes"] = int(dom_info.get("hiddenIf") or 0)
            except Exception:
                pass

            if external_net_hosts:
                updated["dynamic_external_hosts"] = sorted(external_net_hosts)[:6]
            if auto_download_seen:
                updated["dynamic_auto_download"] = True
            updated["dynamic_layer"] = "playwright_verified"
            updated["dynamic_elapsed_sec"] = round(time.monotonic() - t0, 2)

            try:
                context.close()
                browser.close()
            except Exception:
                pass
    except Exception as exc:
        updated["dynamic_layer"] = f"fallback_after_error:{str(exc)[:60]}"
        updated["dynamic_elapsed_sec"] = round(time.monotonic() - t0, 2)

    return updated


def fetch_live_behaviour(target: str, root_dom: str) -> dict:
    behaviour = {
        "final_url": target,
        "http_status": None,
        "bot_blocked_or_evasive": False,
        "sparse_or_js_page": False,
        "redirect_count": 0,
        "redirect_chain": [],
        "cross_domain_redirect": False,
        "meta_refresh_detected": False,
        "title": "",
        "text_snippet": "",
        "has_password_field": False,
        "has_credential_inputs": False,
        "has_file_upload": False,
        "external_form_actions": [],
        "suspicious_form_actions": [],
        "script_obfuscation_hits": [],
        "hidden_iframes": 0,
        "urgency_keywords_found": [],
        "dynamic_layer": "not_needed",
        "dynamic_elapsed_sec": 0.0,
    }
    host = (urlparse(target).hostname or "").lower()
    if _is_blocked_local_or_private_host(host):
        behaviour["fetch_error"] = "Blocked local/private network target"
        return behaviour

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    try:
        resp = _request_with_https_fallback(target, headers)
        behaviour["http_status"] = resp.status_code
        behaviour["final_url"] = resp.url

        if resp.status_code in (403, 429, 503):
            behaviour["bot_blocked_or_evasive"] = True

        chain = [h.url for h in resp.history] + [resp.url]
        behaviour["redirect_chain"] = chain[:8]
        behaviour["redirect_count"] = len(resp.history)

        final_host = (urlparse(resp.url).hostname or "").lower()
        final_root = _root_domain_from_host(final_host)
        if root_dom and final_root and root_dom != final_root:
            behaviour["cross_domain_redirect"] = True

        content_type = resp.headers.get("Content-Type", "").lower()
        if "text/html" in content_type and resp.text:
            html_chunk = resp.text[:130000]
            soup = BeautifulSoup(html_chunk, "html.parser")

            if soup.title and soup.title.string:
                behaviour["title"] = soup.title.string.strip()[:100]

            meta_ref = soup.find("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.I)})
            if meta_ref:
                behaviour["meta_refresh_detected"] = True

            lower_all_check = f"{behaviour['title']} {html_chunk}".lower()
            if any(w in lower_all_check for w in (
                "just a moment", "cf-browser-verification", "attention required",
                "access denied", "enable javascript", "checking your browser"
            )):
                behaviour["bot_blocked_or_evasive"] = True

            script_tags = soup.find_all("script")
            script_blob = "\n".join((s.get_text(" ") or "") for s in script_tags)[:45000]
            obf_patterns = [
                (r"eval\s*\(", "eval()"),
                (r"unescape\s*\(", "unescape()"),
                (r"fromCharCode", "String.fromCharCode"),
                (r"atob\s*\(", "atob() base64 decode"),
                (r"document\.write\s*\(", "document.write()"),
                (r"oncontextmenu\s*=|preventDefault\(\)", "context-menu/event block"),
                (r"window\.location\s*=|location\.replace\s*\(|location\.href\s*=|window\.open\s*\(", "JS redirect/popup"),
            ]
            for pat, label in obf_patterns:
                if re.search(pat, script_blob, re.IGNORECASE):
                    behaviour["script_obfuscation_hits"].append(label)

            for iframe in soup.find_all("iframe"):
                style_attr = (iframe.get("style") or "").lower().replace(" ", "")
                w = str(iframe.get("width") or "").strip()
                h = str(iframe.get("height") or "").strip()
                if "display:none" in style_attr or "visibility:hidden" in style_attr or "opacity:0" in style_attr or w in ("0", "1") or h in ("0", "1"):
                    behaviour["hidden_iframes"] += 1

            for form in soup.find_all("form"):
                action = (form.get("action") or "").strip()
                method = (form.get("method") or "get").strip().lower()
                if action.startswith(("http://", "https://")):
                    act_host = (urlparse(action).hostname or "").lower()
                    act_root = _root_domain_from_host(act_host)
                    if root_dom and act_root and root_dom != act_root:
                        behaviour["external_form_actions"].append(action[:120])
                elif action in ("", "#") or action.lower().startswith("javascript:"):
                    behaviour["suspicious_form_actions"].append(action or "<empty>")
                if method == "get" and (form.find("input", {"type": re.compile(r"password|email", re.I)}) or re.search(r"pass|login|user|otp", str(form), re.I)):
                    behaviour["suspicious_form_actions"].append("GET method on login/credential form")

            behaviour["has_password_field"] = bool(soup.find("input", {"type": re.compile(r"^password$", re.I)}))
            cred_input_hits = False
            for inp in soup.find_all("input"):
                attrs_blob = f"{inp.get('type') or ''} {inp.get('name') or ''} {inp.get('id') or ''} {inp.get('placeholder') or ''}".lower()
                if any(k in attrs_blob for k in ("password", "pass", "email", "username", "user_id", "otp", "pin", "cvv", "card")):
                    cred_input_hits = True
                    break
            behaviour["has_credential_inputs"] = behaviour["has_password_field"] or cred_input_hits
            behaviour["has_file_upload"] = bool(soup.find("input", {"type": re.compile(r"^file$", re.I)}))

            for tag in soup(["script", "style", "noscript"]):
                tag.decompose()

            clean_text = re.sub(r"\s+", " ", soup.get_text(" ")).strip()
            behaviour["text_snippet"] = clean_text[:1500]
            if len(clean_text) < 120 and len(script_tags) >= 1:
                behaviour["sparse_or_js_page"] = True

            lower_all = f"{behaviour['title']} {clean_text}".lower()
            behaviour["urgency_keywords_found"] = [kw for kw in URGENCY_WORDS if kw in lower_all][:8]

    except Exception as e:
        behaviour["fetch_error"] = str(e)[:120]
        behaviour["bot_blocked_or_evasive"] = True

    if _should_run_playwright_layer2(target, root_dom, behaviour):
        try:
            fut = _INTEL_POOL.submit(
                _run_playwright_dynamic_check,
                behaviour.get("final_url") or target,
                root_dom,
                behaviour,
            )
            behaviour = fut.result(timeout=MAX_PLAYWRIGHT_SECONDS)
        except FuturesTimeoutError:
            behaviour["dynamic_layer"] = "timeout_or_fallback"
        except Exception:
            behaviour["dynamic_layer"] = "timeout_or_fallback"

    return behaviour


def check_gsb(urls: list) -> dict:
    if not GSB_API_KEY:
        return {"checked": False, "is_dangerous": False, "threat_type": None}
    unique_urls = [u for u in set(urls) if u]
    if not unique_urls:
        return {"checked": False, "is_dangerous": False, "threat_type": None}
    try:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_API_KEY}"
        payload = {
            "client": {"clientId": "scamsense-soc", "clientVersion": "9.8"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in unique_urls],
            },
        }
        r = requests.post(endpoint, json=payload, timeout=2.2)
        if r.status_code == 200:
            matches = r.json().get("matches") or []
            if matches:
                return {"checked": True, "is_dangerous": True, "threat_type": matches[0].get("threatType", "MALICIOUS")}
            return {"checked": True, "is_dangerous": False, "threat_type": None}
    except Exception:
        pass
    return {"checked": False, "is_dangerous": False, "threat_type": None}


def check_vt(target_url: str) -> dict:
    if not VT_API_KEY or not target_url:
        return {"checked": False, "malicious": 0, "suspicious": 0}
    try:
        url_id = base64.urlsafe_b64encode(target_url.encode()).decode().strip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        r = requests.get(endpoint, headers={"x-apikey": VT_API_KEY}, timeout=2.2)
        if r.status_code == 200:
            stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {}) or {}
            return {
                "checked": True,
                "malicious": int(stats.get("malicious", 0)),
                "suspicious": int(stats.get("suspicious", 0)),
            }
    except Exception:
        pass
    return {"checked": False, "malicious": 0, "suspicious": 0}


def check_urlhaus(target_url: str) -> dict:
    if not target_url:
        return {"checked": False, "listed": False, "threat": None}
    try:
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": target_url}, timeout=2.2)
        if r.status_code == 200:
            data = r.json() or {}
            if data.get("query_status") == "ok":
                return {"checked": True, "listed": True, "threat": data.get("threat") or "malware_url"}
            return {"checked": True, "listed": False, "threat": None}
    except Exception:
        pass
    return {"checked": False, "listed": False, "threat": None}


def check_email_domain_dns(sender: str) -> dict:
    if not sender or "@" not in sender:
        return {"status": "no_sender", "sender_domain": None, "has_mx": False, "has_spf": False, "has_dmarc": False}
    dom = sender.split("@")[-1].strip().lower()
    rep = {"status": "checked", "sender_domain": dom, "has_mx": False, "has_spf": False, "has_dmarc": False}
    try:
        rep["has_mx"] = len(dns.resolver.resolve(dom, "MX", lifetime=1.8)) > 0
    except Exception:
        pass
    try:
        txts = [str(r).lower() for r in dns.resolver.resolve(dom, "TXT", lifetime=1.8)]
        rep["has_spf"] = any("v=spf1" in t for t in txts)
    except Exception:
        pass
    try:
        dmarc_txts = [str(r).lower() for r in dns.resolver.resolve(f"_dmarc.{dom}", "TXT", lifetime=1.8)]
        rep["has_dmarc"] = any("v=dmarc1" in t for t in dmarc_txts)
    except Exception:
        pass
    return rep


def analyze_email_source(raw_input: str) -> dict:
    match = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", (raw_input or "").strip())
    if not match:
        return {"status": "invalid_or_missing_email", "email": None}

    email_addr = match.group(0).lower()
    local_part, dom = email_addr.split("@", 1)
    root_dom = _root_domain_from_host(dom)

    f_dns = _INTEL_POOL.submit(check_email_domain_dns, email_addr)
    f_age = _INTEL_POOL.submit(get_domain_age_rdap, root_dom)
    try:
        dns_rep = f_dns.result(timeout=2.5)
    except Exception:
        dns_rep = {"status": "checked", "sender_domain": dom, "has_mx": False, "has_spf": False, "has_dmarc": False}
    try:
        rdap_rep = f_age.result(timeout=2.5)
    except Exception:
        rdap_rep = {"checked": False, "age_days": None, "created_date": None, "is_newly_registered": False}

    is_disposable = root_dom in DISPOSABLE_EMAIL_DOMAINS or dom in DISPOSABLE_EMAIL_DOMAINS
    is_free_provider = root_dom in FREE_PUBLIC_PROVIDERS
    is_punycode = "xn--" in dom
    risky_tld = any(dom.endswith(tld) for tld in RISKY_TLDS)

    brand_in_dom = [b for b in BRAND_IMPERSONATION_TOKENS if b in dom and b not in root_dom]
    brand_in_local = [b for b in BRAND_IMPERSONATION_TOKENS if b in local_part]
    lure_in_local = [t for t in LOGIN_LURE_TOKENS if t in local_part]

    free_provider_impersonation = bool(
        is_free_provider and (
            brand_in_local
            or any(k in local_part for k in ("support", "helpdesk", "kyc", "billing", "security", "official", "bank", "verify"))
        )
    )

    digit_count = sum(c.isdigit() for c in local_part)
    high_digit_local = len(local_part) >= 6 and (digit_count / len(local_part)) >= 0.45

    return {
        "status": "checked",
        "email": email_addr,
        "local_part": local_part,
        "sender_domain": dom,
        "root_domain": root_dom,
        "dns": dns_rep,
        "domain_age": rdap_rep,
        "is_disposable": is_disposable,
        "is_free_provider": is_free_provider,
        "free_provider_impersonation": free_provider_impersonation,
        "is_punycode": is_punycode,
        "risky_tld": risky_tld,
        "brand_mismatch_in_domain": brand_in_dom,
        "brand_in_local": brand_in_local,
        "lure_in_local": lure_in_local,
        "high_digit_local": high_digit_local,
    }


def analyze_url_deep(url: str) -> dict:
    decoded = unquote((url or "").strip())
    target = decoded if decoded.startswith(("http://", "https://")) else "https://" + decoded
    parsed = urlparse(target)
    host = (parsed.hostname or "").lower()
    root_dom = _root_domain_from_host(host)
    parts = [p for p in host.split(".") if p]

    subdomain_labels = parts[:-2] if len(parts) > 2 else []
    gibberish_subs = [lbl for lbl in subdomain_labels if is_gibberish_label(lbl)]

    behaviour = fetch_live_behaviour(target, root_dom)
    final_u = behaviour.get("final_url") or target

    f_rdap = _INTEL_POOL.submit(get_domain_age_rdap, root_dom)
    f_gsb = _INTEL_POOL.submit(check_gsb, [target, final_u])
    f_vt = _INTEL_POOL.submit(check_vt, final_u)
    f_uh = _INTEL_POOL.submit(check_urlhaus, final_u)
    f_ssl = _INTEL_POOL.submit(get_ssl_info, host)

    try:
        rdap_res = f_rdap.result(timeout=2.5)
    except Exception:
        rdap_res = {"checked": False, "age_days": None, "created_date": None, "is_newly_registered": False}
    try:
        gsb_res = f_gsb.result(timeout=2.5)
    except Exception:
        gsb_res = {"checked": False, "is_dangerous": False, "threat_type": None}
    try:
        vt_res = f_vt.result(timeout=2.5)
    except Exception:
        vt_res = {"checked": False, "malicious": 0, "suspicious": 0}
    try:
        uh_res = f_uh.result(timeout=2.5)
    except Exception:
        uh_res = {"checked": False, "listed": False, "threat": None}
    try:
        ssl_res = f_ssl.result(timeout=2.5)
    except Exception:
        ssl_res = {"tls_valid": False, "issuer": None, "not_after": None}

    heuristics = {
        "protocol": parsed.scheme.upper(),
        "domain": host,
        "root_domain": root_dom,
        "domain_age": rdap_res,
        "is_ip_host": is_ip_address(host),
        "is_punycode": "xn--" in host,
        "subdomain_count": len(subdomain_labels),
        "gibberish_subdomains": gibberish_subs[:4],
        "has_gibberish_subdomain": bool(gibberish_subs),
        "has_at_trap": "@" in (parsed.netloc or ""),
        "risky_tld": any(host.endswith(tld) for tld in RISKY_TLDS),
        "tunnel_or_cloud_host": any(h in host for h in TUNNEL_AND_CLOUD_HOSTS),
        "url_entropy": calc_entropy(target),
        "path_length": len(parsed.path or ""),
        "ssl": ssl_res,
        "wrapper_cloak": inspect_wrapper_and_cloak(target, host),
        "oauth_analysis": inspect_oauth_and_params(target, host),
        "path_context": inspect_path_and_deception(target, host, root_dom),
    }

    return {
        "input_url": url,
        "normalized_url": target,
        "heuristics": heuristics,
        "behaviour": behaviour,
        "google_safe_browsing": gsb_res,
        "virustotal": vt_res,
        "urlhaus_threat_feed": uh_res,
    }
