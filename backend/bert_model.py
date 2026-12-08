"""Inspeksi halaman web live, Forensik DOM/JS mendalam, & Klasifikasi BERT.

Kemampuan analisis tingkat lanjut:
  * Mengikuti rantai redirect secara aman (anti-SSRF di setiap hop).
  * Mendeteksi file unduhan berbahaya (Content-Type / Content-Disposition).
  * Forensik DOM & Script mendalam:
      - Deteksi eksfiltrasi kredensial ke Telegram Bot API / Discord Webhook
        (sangat marak pada phishing kit perbankan & e-wallet Indonesia).
      - Deteksi input sensitif (Password, OTP, PIN, CVV/Kartu, NIK/KTP, Seed Phrase).
      - Deteksi peniruan merek di KONTEN/JUDUL pada domain polos (zero-day phishing!).
      - Deteksi hotlink favicon/logo merek resmi dari domain asing.
      - Deteksi hidden iframe, meta-refresh redirect, dan obfuskasi JS (eval/atob).
  * Quality-gated BERT content classification (tidak membiarkan model eksperimen
    dengan Macro-F1 rendah merusak skor produksi).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
import torch
from bs4 import BeautifulSoup

try:
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
except ImportError:
    AutoModelForSequenceClassification = None
    AutoTokenizer = None

from lexicon import (
    CHALLENGE_PATTERNS,
    PARKED_PATTERNS,
    PHISH_TEXT,
    SCAM_TEXT,
    gambling_score,
    lexicon_score,
)
from urltools import BRANDS, KNOWN_GOOD_TLD_SUFFIXES, host_suffix_match, registered_domain

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CANDIDATE_DIRS = [
    os.path.join(BASE_DIR, "models", "bert_content"),
    os.path.join(BASE_DIR, "models", "bert_category_38_experiment"),
]

LABELS: dict[int, str] = {
    0: "legitimate",
    1: "phishing",
    2: "online_gambling",
}

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")

STOP_WORDS = {
    "the", "and", "for", "that", "this", "with", "from", "your", "have", "are",
    "not", "you", "all", "can", "has", "was", "web", "page", "yang", "dan",
    "dari", "untuk", "pada", "dengan", "ini", "itu", "atau", "adalah", "akan",
    "com", "www", "http", "https", "html", "php", "index",
}

DANGEROUS_CONTENT_TYPES = (
    "application/vnd.android.package-archive",
    "application/x-msdownload",
    "application/x-dosexec",
    "application/x-executable",
    "application/x-sh",
    "application/x-bat",
    "application/octet-stream",
)

# Pola forensik DOM & Script
_TELEGRAM_EXFIL_RE = re.compile(r"api\.telegram\.org/bot[0-9]{6,}:[A-Za-z0-9_-]{20,}", re.I)
_DISCORD_EXFIL_RE = re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", re.I)
_JS_OBFUSCATION_RE = re.compile(
    r"eval\s*\(\s*(?:atob|unescape|decodeURIComponent|function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k)|"
    r"document\.write\s*\(\s*unescape\s*\(|String\.fromCharCode\s*\((?:\s*\d+\s*,){8,}",
    re.I,
)
_JS_REDIRECT_RE = re.compile(
    r"(?:window|top|self)\.location(?:\.href)?\s*=\s*['\"]https?://|"
    r"location\.(?:replace|assign)\s*\(\s*['\"]https?://",
    re.I,
)

# Input sensitif (tanpa harus bertipe password)
_SENSITIVE_FIELD_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("Kata Sandi", re.compile(r"password|passwd|kata\s*sandi|sandi", re.I)),
    ("Kode OTP", re.compile(r"\botp\b|kode\s*(?:otp|verifikasi|keamanan)|sms\s*code|verification\s*code", re.I)),
    ("PIN / MPIN", re.compile(r"\bm?pin\b|pin\s*(?:atm|transaksi|bca|bri|dana|ovo|gopay)", re.I)),
    ("Kartu / CVV", re.compile(r"\bcvv\b|\bcvc\b|card\s*number|nomor\s*kartu|expired\s*date|masa\s*berlaku\s*kartu", re.I)),
    ("NIK / KTP", re.compile(r"\bnik\b|\bktp\b|ibu\s*kandung|nama\s*gadis\s*ibu", re.I)),
    ("Seed Phrase / Wallet", re.compile(r"seed\s*phrase|recovery\s*phrase|private\s*key|mnemonic|12\s*word", re.I)),
    ("Rekening / Saldo", re.compile(r"no(?:mor)?\s*rekening|saldo\s*terakhir|saldo\s*akhir", re.I)),
]

# Merek prioritas tinggi untuk deteksi peniruan di judul/konten (domain polos)
_CONTENT_BRAND_PATTERNS: dict[str, re.Pattern] = {
    "bca": re.compile(r"\b(?:bank\s*bca|bca\s*mobile|klikbca|mybca|halo\s*bca)\b", re.I),
    "bri": re.compile(r"\b(?:bank\s*bri|brimo|bri\s*mobile|internet\s*banking\s*bri|tarif\s*bri)\b", re.I),
    "bni": re.compile(r"\b(?:bank\s*bni|bni\s*mobile|wondr\s*bni)\b", re.I),
    "mandiri": re.compile(r"\b(?:bank\s*mandiri|livin\s*by\s*mandiri|mandiri\s*online)\b", re.I),
    "bsi": re.compile(r"\b(?:bank\s*syariah\s*indonesia|bsi\s*mobile|byond\s*by\s*bsi)\b", re.I),
    "dana": re.compile(r"\b(?:dana\s*kaget|dompet\s*digital\s*dana|akun\s*dana|saldo\s*dana)\b", re.I),
    "ovo": re.compile(r"\b(?:ovo\s*cash|akun\s*ovo|saldo\s*ovo)\b", re.I),
    "gopay": re.compile(r"\b(?:gopay|gojek\s*indonesia)\b", re.I),
    "shopee": re.compile(r"\b(?:shopee\s*pay|shopeepay|shopee\s*indonesia|undian\s*shopee)\b", re.I),
    "tokopedia": re.compile(r"\b(?:tokopedia\s*care|akun\s*tokopedia)\b", re.I),
    "paypal": re.compile(r"\b(?:paypal)\b", re.I),
    "microsoft": re.compile(r"\b(?:microsoft\s*365|office\s*365|outlook\s*web|microsoft\s*account)\b", re.I),
    "apple": re.compile(r"\b(?:apple\s*id|icloud\s*login|find\s*my\s*iphone)\b", re.I),
    "google": re.compile(r"\b(?:sign\s*in\s*[-–]\s*google\s*accounts|google\s*security\s*alert)\b", re.I),
    "facebook": re.compile(r"\b(?:facebook\s*[-–]\s*log\s*in|meta\s*business\s*support|meta\s*\|\s*request\s*review)\b", re.I),
    "instagram": re.compile(r"\b(?:instagram\s*badge|instagram\s*verified\s*support|copyright\s*infringement\s*instagram)\b", re.I),
    "whatsapp": re.compile(r"\b(?:whatsapp\s*web\s*verif|grup\s*whatsapp|undang\s*whatsapp)\b", re.I),
    "netflix": re.compile(r"\b(?:netflix\s*billing|netflix\s*account\s*suspended|update\s*payment\s*netflix)\b", re.I),
    "djp": re.compile(r"\b(?:djp\s*online|direktorat\s*jenderal\s*pajak|coretax\s*djp)\b", re.I),
    "bpjs": re.compile(r"\b(?:bpjs\s*kesehatan|bpjs\s*ketenagakerjaan|bantuan\s*bpjs)\b", re.I),
    "metamask": re.compile(r"\b(?:metamask\s*wallet|connect\s*metamask)\b", re.I),
    "binance": re.compile(r"\b(?:binance\s*login|binance\s*verify|binance\s*airdrop)\b", re.I),
    "steam": re.compile(r"\b(?:steam\s*community|steam\s*login|free\s*steam\s*gift)\b", re.I),
    "roblox": re.compile(r"\b(?:roblox\s*login|free\s*robux|private\s*server.*roblox)\b", re.I),
}

# Domain widget/analitik resmi yang wajar memakai iframe tersembunyi (GTM, chat, captcha)
_BENIGN_IFRAME_DOMAINS = {
    "googletagmanager.com", "google.com", "doubleclick.net", "googlesyndication.com",
    "googleadservices.com", "facebook.com", "instagram.com", "youtube.com", "youtu.be",
    "tiktok.com", "twitter.com", "x.com", "cloudflare.com", "recaptcha.net", "hcaptcha.com",
    "tawk.to", "crisp.chat", "zendesk.com", "intercom.io", "hubspot.com", "hotjar.com",
    "clarity.ms", "midtrans.com", "xendit.co", "stripe.com", "whatsapp.com", "wa.me",
    "doran.id", "qontak.com", "mekari.com", "freshchat.com", "livechatinc.com",
}
_URGENCY_OR_AUTH_RE = re.compile(
    r"login|log\s*in|sign\s*in|masuk|daftar|verifikasi|verify|tarif|blokir|suspend|"
    r"klaim|claim|hadiah|kaget|otp|pin|password|sandi|konfirmasi|confirm|update|"
    r"appeal|review|restrict|perbarui|rekening|saldo|airdrop|wallet|undangan",
    re.I,
)

# ── Load model BERT terbaik yang tersedia ───────────────────────────────────

_model: Optional[AutoModelForSequenceClassification] = None
_tokenizer: Optional[AutoTokenizer] = None
_model_dir: Optional[str] = None
_model_usable: bool = False
_model_macro_f1: Optional[float] = None
_load_error: Optional[str] = None


def _read_macro_f1(eval_path: str) -> Optional[float]:
    if not os.path.exists(eval_path):
        return None
    try:
        with open(eval_path, encoding="utf-8") as f:
            ev = json.load(f)
        if isinstance(ev.get("test"), dict) and "macro_f1" in ev["test"]:
            return float(ev["test"]["macro_f1"])
        rep = ev.get("classification_report", "")
        m = re.search(r"macro avg\s+[\d.]+\s+[\d.]+\s+([\d.]+)", str(rep))
        if m:
            return float(m.group(1))
    except Exception:
        pass
    return None


for _cand in CANDIDATE_DIRS:
    if AutoTokenizer is None or AutoModelForSequenceClassification is None:
        _load_error = "Paket transformers tidak terpasang (mode ringan aktif)."
        break
    if not os.path.isdir(_cand):
        continue
    has_weights = any(
        os.path.exists(os.path.join(_cand, fn))
        for fn in ("model.safetensors", "pytorch_model.bin")
    )
    if not has_weights:
        _load_error = f"Bobot model tidak ditemukan di {_cand} (jalankan training/train_bert.py)."
        continue
    try:
        _tokenizer = AutoTokenizer.from_pretrained(_cand)
        _model = AutoModelForSequenceClassification.from_pretrained(_cand)
        _model.to(DEVICE)
        _model.eval()
        _model_dir = _cand
        _model_macro_f1 = _read_macro_f1(os.path.join(_cand, "evaluation.json"))
        _model_usable = _model_macro_f1 is None or _model_macro_f1 >= 0.60
        _load_error = None
        state_txt = "aktif" if _model_usable else f"mode-observasi (Macro-F1={_model_macro_f1} < 0.60)"
        print(f"[bert_model] Dimuat dari {_cand} [{state_txt}] · Device: {DEVICE}")
        break
    except Exception as _e:
        _load_error = str(_e)
        print(f"[bert_model] Gagal memuat {_cand}: {_load_error}")


def status() -> dict:
    return {
        "loaded": _model is not None,
        "usable": _model_usable,
        "model_dir": os.path.basename(_model_dir) if _model_dir else None,
        "macro_f1": _model_macro_f1,
        "device": str(DEVICE),
        "error": _load_error,
    }


# ── Forensik HTML / DOM / JS Mendalam (murni offline, mudah diuji) ──────────

def analyze_html_forensics(html: str, current_url: str) -> dict:
    """Ekstrak sinyal phishing & malware mendalam dari mentahan HTML + script."""
    parsed = urlparse(current_url)
    host = (parsed.hostname or "").lower().rstrip(".")
    final_reg = registered_domain(host) if host else ""
    is_official_any = any(
        final_reg in domains or any(host == d or host.endswith("." + d) for d in domains)
        for domains in BRANDS.values()
    ) or bool(host_suffix_match(host, KNOWN_GOOD_TLD_SUFFIXES))

    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    m = soup.find("meta", attrs={"name": "description"}) or soup.find(
        "meta", attrs={"property": "og:description"}
    )
    desc = (m.get("content") or "").strip() if m else ""
    headings = " ".join(h.get_text(" ", strip=True) for h in soup.find_all(["h1", "h2"])[:4])

    # 1. Script & eksfiltrasi (Telegram Bot / Discord Webhook / obfuskasi JS)
    raw_scripts = "\n".join(s.string or s.get_text() or "" for s in soup.find_all("script"))
    full_raw = html + "\n" + raw_scripts
    telegram_exfil = bool(_TELEGRAM_EXFIL_RE.search(full_raw))
    discord_exfil = bool(_DISCORD_EXFIL_RE.search(full_raw))
    js_obfuscated = bool(_JS_OBFUSCATION_RE.search(raw_scripts))
    js_redirect = bool(_JS_REDIRECT_RE.search(raw_scripts))

    # 2. Meta-refresh redirect lintas domain
    meta_refresh_target = None
    for meta_tag in soup.find_all("meta", attrs={"http-equiv": re.compile(r"refresh", re.I)}):
        content = meta_tag.get("content") or ""
        rm = re.search(r"url\s*=\s*['\"]?([^'\";\s]+)", content, re.I)
        if rm:
            target = urljoin(current_url, rm.group(1))
            t_reg = registered_domain((urlparse(target).hostname or "").lower())
            if t_reg and final_reg and t_reg != final_reg:
                meta_refresh_target = target
                break

    # 3. Hidden iframe eksternal (abaikan <noscript> GTM & widget analitik/chat resmi)
    hidden_iframe = False
    for ifr in soup.find_all("iframe"):
        if ifr.find_parent("noscript") is not None:
            continue
        src = (ifr.get("src") or "").strip()
        style = (ifr.get("style") or "").lower().replace(" ", "")
        w = str(ifr.get("width") or "").strip()
        h_attr = str(ifr.get("height") or "").strip()
        is_hidden = (
            "display:none" in style
            or "visibility:hidden" in style
            or "opacity:0" in style
            or w in ("0", "0px", "1", "1px")
            or h_attr in ("0", "0px", "1", "1px")
        )
        if is_hidden and src.startswith(("http://", "https://")):
            src_reg = registered_domain((urlparse(src).hostname or "").lower())
            if src_reg and src_reg != final_reg and src_reg not in _BENIGN_IFRAME_DOMAINS:
                hidden_iframe = True
                break

    # 4. Deteksi formulir & input sensitif (Password, OTP, PIN, CVV, NIK, Seed Phrase)
    has_login_form = False
    external_form_action = False
    sensitive_fields: list[str] = []

    for inp in soup.find_all(["input", "textarea"]):
        itype = (inp.get("type") or "").lower()
        if itype in ("hidden", "submit", "button", "checkbox", "radio", "image", "reset"):
            continue
        if itype == "password":
            has_login_form = True
            if "Kata Sandi" not in sensitive_fields:
                sensitive_fields.append("Kata Sandi")
        blob = " ".join(
            str(inp.get(attr) or "")
            for attr in ("name", "id", "placeholder", "aria-label", "autocomplete")
        )
        for label_name, pat in _SENSITIVE_FIELD_PATTERNS:
            if pat.search(blob) and label_name not in sensitive_fields:
                sensitive_fields.append(label_name)

    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        if action.startswith(("http://", "https://")):
            act_reg = registered_domain((urlparse(action).hostname or "").lower())
            if act_reg and final_reg and act_reg != final_reg:
                external_form_action = True
        if _TELEGRAM_EXFIL_RE.search(action) or _DISCORD_EXFIL_RE.search(action):
            telegram_exfil = telegram_exfil or ("telegram" in action.lower())
            discord_exfil = discord_exfil or ("discord" in action.lower())
            external_form_action = True

    # 5. Hotlink favicon / logo langsung dari domain resmi merek lain
    hotlinked_brand = None
    if not is_official_any:
        asset_urls = []
        for lk in soup.find_all("link", rel=lambda r: r and any("icon" in x.lower() for x in (r if isinstance(r, list) else [r]))):
            if lk.get("href"):
                asset_urls.append(lk["href"])
        for img in soup.find_all("img")[:15]:
            if img.get("src"):
                asset_urls.append(img["src"])
        for aurl in asset_urls:
            if not aurl.startswith(("http://", "https://")):
                continue
            ahost = (urlparse(aurl).hostname or "").lower()
            areg = registered_domain(ahost)
            if not areg or areg == final_reg:
                continue
            for brand, official_list in BRANDS.items():
                if areg in official_list and brand not in ("google", "cloudflare"):
                    hotlinked_brand = (brand, official_list[0])
                    break
            if hotlinked_brand:
                break

    # 6. Ekstrak teks bersih
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()
    body = " ".join(soup.get_text(" ", strip=True).split())
    combined = " ".join(x for x in (title, desc, body) if x).strip()

    # 7. Peniruan merek di JUDUL/KONTEN pada domain polos (Zero-Day Phishing!)
    brand_content_impersonation = None
    if not is_official_any:
        header_text = f"{title} {headings} {desc}"
        has_auth_or_urgency = (
            has_login_form
            or len(sensitive_fields) > 0
            or bool(_URGENCY_OR_AUTH_RE.search(f"{header_text} {body[:800]}"))
        )
        if has_auth_or_urgency:
            for brand, pat in _CONTENT_BRAND_PATTERNS.items():
                official_list = BRANDS.get(brand, [])
                if final_reg in official_list:
                    continue
                if pat.search(header_text) or (
                    (has_login_form or len(sensitive_fields) > 0) and pat.search(body[:1200])
                ):
                    brand_content_impersonation = {
                        "brand": brand,
                        "official": official_list[:2],
                    }
                    break
        if not brand_content_impersonation and hotlinked_brand and (has_login_form or sensitive_fields):
            brand_content_impersonation = {
                "brand": hotlinked_brand[0],
                "official": [hotlinked_brand[1]],
            }

    return {
        "title": title,
        "description": desc[:400],
        "text": combined[:15000],
        "snippet": combined[:1200],
        "has_login_form": has_login_form,
        "external_form_action": external_form_action,
        "sensitive_fields": sensitive_fields[:6],
        "telegram_exfil": telegram_exfil,
        "discord_exfil": discord_exfil,
        "js_obfuscated": js_obfuscated,
        "js_redirect": js_redirect and len(body) < 400,
        "meta_refresh_target": meta_refresh_target,
        "hidden_iframe": hidden_iframe,
        "hotlinked_brand": hotlinked_brand[0] if hotlinked_brand else None,
        "brand_content_impersonation": brand_content_impersonation,
    }


# ── Validasi SSRF & pengambilan halaman aman ────────────────────────────────

def _validate_url(url: str) -> bool:
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname or parsed.username or parsed.password:
            return False
        if hostname == "localhost" or hostname.endswith((".localhost", ".local")):
            return False
        for addr in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM):
            if not ipaddress.ip_address(addr[4][0]).is_global:
                return False
        return True
    except Exception:
        return False


def fetch_page_data(url: str, timeout: int = 8, max_redirects: int = 5) -> dict:
    """Ambil halaman web secara aman, ikuti redirect, & jalankan forensik DOM/JS."""
    parsed = urlparse(url)
    default_title = parsed.netloc

    result = {
        "url": url,
        "final_url": url,
        "redirect_chain": [url],
        "title": default_title,
        "description": "",
        "text": "",
        "snippet": "",
        "tokens": [],
        "gambling_score": 0.0,
        "gambling_phrases": [],
        "phish_text_score": 0.0,
        "phish_phrases": [],
        "scam_text_score": 0.0,
        "scam_phrases": [],
        "has_login_form": False,
        "external_form_action": False,
        "sensitive_fields": [],
        "telegram_exfil": False,
        "discord_exfil": False,
        "js_obfuscated": False,
        "js_redirect": False,
        "meta_refresh_target": None,
        "hidden_iframe": False,
        "hotlinked_brand": None,
        "brand_content_impersonation": None,
        "is_binary_download": False,
        "download_filename": "",
        "is_challenge_page": False,
        "is_parked_domain": False,
        "http_status": None,
        "content_type": "",
        "accessible": False,
        "fetch_error": None,
    }

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
    }

    resp = None
    current = url
    try:
        for _ in range(max_redirects + 1):
            if not _validate_url(current):
                result["fetch_error"] = "Domain tidak dapat di-resolve atau mengarah ke jaringan lokal."
                break
            resp = requests.get(
                current,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
            )
            result["http_status"] = resp.status_code
            if 300 <= resp.status_code < 400 and resp.headers.get("Location"):
                nxt = urljoin(current, resp.headers["Location"])
                resp.close()
                resp = None
                if nxt not in result["redirect_chain"]:
                    result["redirect_chain"].append(nxt)
                current = nxt
                continue
            break

        result["final_url"] = current

        if resp is not None:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            cdisp = resp.headers.get("Content-Disposition") or ""
            result["content_type"] = ctype.split(";")[0].strip()

            fname_match = re.search(r'filename="?([^";]+)"?', cdisp, re.I)
            if fname_match:
                result["download_filename"] = fname_match.group(1).strip()
            if any(dt in ctype for dt in DANGEROUS_CONTENT_TYPES) or (
                result["download_filename"].lower().endswith((".apk", ".exe", ".msi", ".bat", ".scr", ".zip"))
            ):
                result["is_binary_download"] = True
                result["accessible"] = True
            elif "html" in ctype or "text/" in ctype:
                raw = bytearray()
                for chunk in resp.iter_content(chunk_size=8192):
                    if chunk:
                        raw.extend(chunk)
                        if len(raw) > 800_000:
                            break
                html = bytes(raw).decode(resp.encoding or "utf-8", errors="replace")
                forensics = analyze_html_forensics(html, current)
                result.update(forensics)
                result["title"] = forensics["title"] or urlparse(current).netloc or default_title
                result["accessible"] = resp.status_code < 400 and len(forensics["text"]) > 0

                head = f"{result['title']} {result['text'][:600]}"
                result["is_challenge_page"] = bool(CHALLENGE_PATTERNS.search(head))
                result["is_parked_domain"] = bool(PARKED_PATTERNS.search(head))
    except requests.exceptions.Timeout:
        result["fetch_error"] = "Waktu koneksi habis (timeout)."
    except requests.exceptions.SSLError:
        result["fetch_error"] = "Sertifikat SSL/TLS situs tidak valid atau bermasalah."
    except requests.exceptions.RequestException as e:
        result["fetch_error"] = f"Halaman tidak dapat diakses ({type(e).__name__})."
    finally:
        if resp is not None:
            resp.close()

    # Skor leksikon konten
    analysis_text = result["text"]
    if analysis_text and not result["is_challenge_page"]:
        g_score, g_phrases = gambling_score(analysis_text)
        p_score, p_phrases = lexicon_score(analysis_text, PHISH_TEXT, scale=18)
        s_score, s_phrases = lexicon_score(analysis_text, SCAM_TEXT, scale=18)
        result["gambling_score"] = g_score
        result["gambling_phrases"] = g_phrases
        result["phish_text_score"] = p_score
        result["phish_phrases"] = p_phrases
        result["scam_text_score"] = s_score
        result["scam_phrases"] = s_phrases

    # Token representatif untuk Evidence & Token Highlighting
    tokens_list: list[str] = []
    final_parsed = urlparse(result["final_url"])
    host_parts = [
        p for p in (final_parsed.hostname or "").lower().split(".")
        if len(p) >= 3 and p not in ("www", "com", "org", "net", "app")
    ]
    path_parts = [
        p for p in re.split(r"[/_\-\.\?&=]", final_parsed.path.lower())
        if len(p) >= 3 and not p.isdigit()
    ]
    body_words = [
        w for w in re.findall(r"[a-zA-Z]{4,}", (result["title"] + " " + result["snippet"]).lower())
        if w not in STOP_WORDS
    ]
    for item in host_parts + path_parts + body_words:
        if item not in tokens_list:
            tokens_list.append(item)
        if len(tokens_list) >= 10:
            break
    result["tokens"] = tokens_list

    return result


# ── Inferensi BERT pada konten halaman ──────────────────────────────────────

def classify_content(page_data: dict) -> Optional[dict]:
    if _model is None or _tokenizer is None:
        return None
    if not page_data.get("accessible") or page_data.get("is_challenge_page"):
        return None

    formatted = " | ".join(
        part for part in (
            f"URL: {page_data.get('final_url', '')}",
            f"TITLE: {page_data.get('title', '')}",
            f"DESC: {page_data.get('description', '')}",
            f"CONTENT: {(page_data.get('text') or '')[:2500]}",
        )
        if part.split(": ", 1)[1].strip()
    )
    if len(formatted) < 40:
        return None

    try:
        enc = _tokenizer(
            formatted,
            truncation=True,
            max_length=256,
            padding="max_length",
            return_tensors="pt",
        )
        enc = {k: v.to(DEVICE) for k, v in enc.items()}
        with torch.no_grad():
            probs = torch.softmax(_model(**enc).logits, dim=1)[0].cpu().tolist()
        prob_map = {LABELS[i]: round(float(probs[i]), 4) for i in range(len(probs))}
        top_id = int(max(range(len(probs)), key=lambda i: probs[i]))
        return {
            "category": LABELS[top_id],
            "confidence": round(float(probs[top_id]), 4),
            "probabilities": prob_map,
            "usable": _model_usable,
            "macro_f1": _model_macro_f1,
        }
    except Exception as e:
        print(f"[bert_model] Inferensi error: {e}")
        return None


def classify(url: str) -> dict:
    page_data = fetch_page_data(url)
    page_data["bert"] = classify_content(page_data)
    return page_data
