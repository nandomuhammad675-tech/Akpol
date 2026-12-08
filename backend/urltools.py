"""Utilitas URL bersama (dipakai backend DAN skrip training).

Semua fungsi di sini murni Python (tanpa dependensi eksternal) supaya
fitur yang dipakai saat training identik dengan fitur saat inferensi.
"""
from __future__ import annotations

import math
import re
import zlib
from urllib.parse import urlparse, urlunparse, unquote

# ── Daftar referensi ─────────────────────────────────────────────────────────

# Sufiks multi-bagian yang umum (registrable domain = label + sufiks ini).
MULTI_SUFFIXES = {
    "co.id", "ac.id", "go.id", "or.id", "sch.id", "web.id", "my.id", "biz.id",
    "net.id", "mil.id", "desa.id", "ponpes.id",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "com.br", "com.my", "com.sg", "com.ph", "com.vn", "com.cn", "com.hk",
    "com.tw", "co.jp", "co.kr", "co.in", "co.th", "co.za", "com.mx",
    "com.ar", "com.tr", "com.pk", "com.bd", "com.ng", "com.pa", "com.co",
    "github.io", "vercel.app", "netlify.app", "pages.dev", "web.app",
    "firebaseapp.com", "herokuapp.com", "blogspot.com", "wixsite.com",
    "weebly.com", "glitch.me", "onrender.com", "000webhostapp.com",
    "workers.dev", "repl.co", "replit.app", "framer.app", "webflow.io",
    "azurewebsites.net", "cloudfront.net", "appspot.com", "translate.goog",
}

# Platform hosting gratis/berbagi: sering dipakai untuk halaman phishing.
FREE_HOSTING = {
    "github.io", "vercel.app", "netlify.app", "pages.dev", "web.app",
    "firebaseapp.com", "herokuapp.com", "blogspot.com", "wixsite.com",
    "weebly.com", "glitch.me", "onrender.com", "000webhostapp.com",
    "workers.dev", "repl.co", "replit.app", "framer.app", "webflow.io",
    "azurewebsites.net", "appspot.com", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "s3.amazonaws.com", "r2.dev", "surge.sh",
    "square.site", "godaddysites.com", "mystrikingly.com", "jimdosite.com",
    "sites.google.com", "forms.gle", "ipfs.io", "dweb.link",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "s.id",
    "rb.gy", "ow.ly", "buff.ly", "shorturl.at", "tiny.cc", "lnkd.in",
    "rebrand.ly", "bl.ink", "t.ly", "v.gd", "shorte.st", "adf.ly",
    "linktr.ee", "heylink.me", "bitly.com", "short.link", "shortlink.es",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "zip",
    "icu", "cyou", "buzz", "rest", "monster", "sbs", "cfd", "lol", "quest",
    "bond", "mov", "country", "kim", "loan", "win", "bid", "vip", "live",
    "shop", "online", "site", "fun", "pw", "cc", "su", "ws", "today",
}

PHISH_KEYWORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verif", "update",
    "secure", "account", "password", "confirm", "wallet", "webscr", "banking",
    "unlock", "suspend", "recovery", "validate", "billing", "invoice",
    "authenticate", "auth", "support", "helpdesk", "claim", "reward", "hadiah",
    "bonus", "gift", "promo", "free", "otp", "kyc", "token", "airdrop",
]

GAMBLING_URL_TERMS = [
    "casino", "slot", "gacor", "togel", "judi", "poker", "betting", "sbobet",
    "maxwin", "jackpot", "baccarat", "roulette", "sportsbook", "domino",
    "bandar", "toto", "4d", "rtp", "scatter", "pragmatic", "bet", "qq",
    "zeus", "olympus", "mahjong", "spin", "lottery", "lotto", "apuesta",
    "aposta", "kasino", "cassino",
]

DANGEROUS_EXTENSIONS = (
    ".apk", ".xapk", ".exe", ".scr", ".msi", ".bat", ".cmd", ".vbs", ".js",
    ".jar", ".ps1", ".hta", ".dll", ".iso", ".img", ".dmg", ".pkg",
)
ARCHIVE_EXTENSIONS = (".zip", ".rar", ".7z", ".tar", ".gz")

# Merek → daftar domain resmi (registrable domain).
BRANDS: dict[str, list[str]] = {
    "paypal": ["paypal.com", "paypal.me"],
    "google": ["google.com", "google.co.id", "youtube.com", "gmail.com", "goo.gl", "g.co", "withgoogle.com", "googleusercontent.com"],
    "facebook": ["facebook.com", "fb.com", "fb.me", "meta.com", "messenger.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "wa.me", "whatsapp.net"],
    "telegram": ["telegram.org", "t.me", "telegram.me"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "office365.com", "sharepoint.com", "bing.com", "msn.com"],
    "outlook": ["outlook.com", "live.com", "office.com", "microsoft.com"],
    "office365": ["office.com", "microsoft.com", "office365.com"],
    "apple": ["apple.com", "icloud.com"],
    "icloud": ["icloud.com", "apple.com"],
    "netflix": ["netflix.com"],
    "amazon": ["amazon.com", "amazon.co.jp", "amazon.co.uk", "amazonaws.com", "aws.amazon.com"],
    "shopee": ["shopee.co.id", "shopee.com", "shopee.sg", "shopee.com.my"],
    "tokopedia": ["tokopedia.com", "tokopedia.link"],
    "lazada": ["lazada.co.id", "lazada.com"],
    "bukalapak": ["bukalapak.com"],
    "gojek": ["gojek.com", "gopay.co.id"],
    "gopay": ["gopay.co.id", "gojek.com"],
    "grab": ["grab.com"],
    "dana": ["dana.id"],
    "ovo": ["ovo.id"],
    "bca": ["bca.co.id", "klikbca.com"],
    "klikbca": ["klikbca.com", "bca.co.id"],
    "bni": ["bni.co.id"],
    "bri": ["bri.co.id"],
    "brimo": ["bri.co.id"],
    "mandiri": ["bankmandiri.co.id", "mandiri.co.id"],
    "livin": ["bankmandiri.co.id"],
    "bsi": ["bankbsi.co.id"],
    "cimb": ["cimbniaga.co.id", "cimb.com"],
    "danamon": ["danamon.co.id"],
    "permata": ["permatabank.com"],
    "jenius": ["jenius.com"],
    "telkomsel": ["telkomsel.com"],
    "indihome": ["indihome.co.id"],
    "pertamina": ["pertamina.com", "mypertamina.id"],
    "pln": ["pln.co.id"],
    "bpjs": ["bpjs-kesehatan.go.id", "bpjsketenagakerjaan.go.id"],
    "djp": ["pajak.go.id"],
    "binance": ["binance.com"],
    "metamask": ["metamask.io"],
    "coinbase": ["coinbase.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "roblox": ["roblox.com"],
    "tiktok": ["tiktok.com"],
    "twitter": ["twitter.com", "x.com", "t.co"],
    "linkedin": ["linkedin.com", "lnkd.in"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "jne": ["jne.co.id"],
    "jnt": ["jet.co.id"],
    "docusign": ["docusign.com", "docusign.net"],
    "dropbox": ["dropbox.com"],
    "adobe": ["adobe.com"],
    "yahoo": ["yahoo.com"],
    "spotify": ["spotify.com"],
}

# Brand pendek → harus cocok persis dengan token (hindari "dana" ⊂ "danamon").
SHORT_BRAND_LEN = 4

KNOWN_GOOD_TLD_SUFFIXES = ("go.id", "ac.id", "sch.id", "mil.id", "desa.id")

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)


class InvalidURL(ValueError):
    """URL tidak valid; pesan dipakai langsung sebagai pesan error ke pengguna."""


# ── Parsing ─────────────────────────────────────────────────────────────────

def normalize_url(raw: str) -> str:
    """Rapikan input pengguna menjadi URL http(s) lengkap atau lempar InvalidURL."""
    s = (raw or "").strip()
    if not s:
        raise InvalidURL("Masukkan URL terlebih dahulu.")
    if len(s) > 2048:
        raise InvalidURL("URL terlalu panjang (maksimal 2048 karakter).")
    if re.search(r"\s", s):
        raise InvalidURL("URL tidak boleh mengandung spasi.")
    if s.lower().startswith(("javascript:", "data:", "file:", "vbscript:")):
        raise InvalidURL("Skema URL ini tidak dapat diperiksa demi keamanan.")
    if not SCHEME_RE.match(s):
        s = "https://" + s
    try:
        u = urlparse(s)
        _ = u.port  # memicu ValueError bila port tidak valid
        host = (u.hostname or "").lower().rstrip(".")
    except ValueError:
        raise InvalidURL("Format URL tidak valid. Contoh: https://contoh.com")
    if u.scheme.lower() not in ("http", "https"):
        raise InvalidURL("Hanya URL berawalan http:// atau https:// yang dapat diperiksa.")
    if not host:
        raise InvalidURL("Format URL tidak valid. Contoh: https://contoh.com")
    if not is_ip(host) and "." not in host:
        raise InvalidURL("Nama domain tidak valid. Contoh: https://contoh.com")
    return urlunparse((u.scheme.lower(), u.netloc, u.path or "/", u.params, u.query, u.fragment))


def is_ip(host: str) -> bool:
    return bool(IP_RE.match(host)) or ":" in host


def split_url(url: str) -> tuple[str, str, str]:
    """Kembalikan (scheme, host, path+query) dalam huruf kecil."""
    s = url if SCHEME_RE.match(url) else "https://" + url
    try:
        u = urlparse(s)
        host = (u.hostname or "").lower().rstrip(".")
    except ValueError:
        return "https", url.lower(), ""
    rest = u.path or "/"
    if u.query:
        rest += "?" + u.query
    return u.scheme.lower(), host, rest.lower()


def registered_domain(host: str) -> str:
    host = (host or "").lower().rstrip(".")
    if not host or is_ip(host):
        return host
    parts = host.split(".")
    for n in (3, 2):  # cek sufiks multi-bagian (mis. "s3.amazonaws.com" tidak; "co.id" ya)
        if len(parts) > n and ".".join(parts[-n:]) in MULTI_SUFFIXES:
            return ".".join(parts[-(n + 1):])
    if len(parts) >= 2 and ".".join(parts[-2:]) in MULTI_SUFFIXES:
        return ".".join(parts[-3:]) if len(parts) >= 3 else host
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def domain_label(reg: str) -> str:
    """Label utama domain terdaftar: 'paypal' untuk 'paypal.com'."""
    return reg.split(".")[0] if reg else ""


def host_suffix_match(host: str, suffixes) -> str | None:
    for suf in suffixes:
        if host == suf or host.endswith("." + suf):
            return suf
    return None


def tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def deleet(s: str) -> str:
    return s.translate(LEET)


def levenshtein(a: str, b: str, limit: int = 3) -> int:
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def find_brand_impersonation(host: str) -> tuple[str, list[str]] | None:
    """Deteksi nama merek pada host yang BUKAN domain resminya (termasuk typosquatting)."""
    if not host or is_ip(host):
        return None
    reg = registered_domain(host)
    host_toks = tokens(host)
    label = domain_label(reg)
    for brand, official in BRANDS.items():
        if reg in official or any(host == o or host.endswith("." + o) for o in official):
            continue
        hit = False
        for t in host_toks:
            tt = deleet(t)
            if len(brand) <= SHORT_BRAND_LEN:
                if tt == brand:
                    hit = True
            elif brand in tt:
                hit = True
            if hit:
                break
        if not hit and len(brand) >= 5 and label and label != brand:
            # typosquatting: paypa1, faceb00k, g00gle, tokopedla, dll.
            if levenshtein(deleet(label), brand, 2) <= (1 if len(brand) < 7 else 2):
                hit = True
        if hit:
            return brand, official
    return None


def path_extension(path: str) -> str:
    p = unquote(path.split("?")[0].split("#")[0]).lower()
    m = re.search(r"(\.[a-z0-9]{1,5})$", p)
    return m.group(1) if m else ""


# ── Fitur untuk model URL (hashing trick) ───────────────────────────────────

NUM_BUCKETS = 2 ** 18
DENSE_NAMES = [
    "len_url", "len_host", "len_path", "dots_host", "hyphens_host",
    "digit_ratio_host", "subdomains", "is_ip", "is_https", "has_at",
    "query_params", "path_depth", "entropy_host", "has_port", "shortener",
    "suspicious_tld", "free_hosting", "punycode", "digits_label",
    "longest_token", "double_slash", "pct_encoded", "dangerous_ext",
    "phish_kw", "gamb_kw", "brand_mismatch",
]


def _h(feature: str) -> int:
    return zlib.crc32(feature.encode("utf-8")) % NUM_BUCKETS


def url_sparse_features(url: str) -> list[int]:
    """Indeks fitur sparse: n-gram karakter + token untuk host & path."""
    scheme, host, rest = split_url(url)
    rest = rest[:256]
    reg = registered_domain(host)
    feats: list[str] = [f"sc:{scheme}", f"tld:{host.rsplit('.', 1)[-1]}", f"rd:{reg}"]
    h = f"^{host}$"
    for n in (3, 4, 5):
        feats.extend("h" + str(n) + ":" + h[i:i + n] for i in range(max(0, len(h) - n + 1)))
    if rest and rest != "/":
        p = f"^{rest}$"
        for n in (3, 4):
            feats.extend("p" + str(n) + ":" + p[i:i + n] for i in range(max(0, len(p) - n + 1)))
    feats.extend("ht:" + t for t in tokens(host))
    feats.extend("pt:" + t for t in tokens(rest)[:40])
    return [_h(f) for f in feats] or [0]


def url_dense_features(url: str) -> list[float]:
    scheme, host, rest = split_url(url)
    reg = registered_domain(host)
    label = domain_label(reg)
    ip = is_ip(host)
    parts = host.split(".") if host else []
    reg_parts = reg.count(".") + 1 if reg else 0
    toks = tokens(host + " " + rest)
    hay = host + rest
    digits_host = sum(c.isdigit() for c in host)
    try:
        port = urlparse(url if SCHEME_RE.match(url) else "https://" + url).port
    except ValueError:
        port = None
    f = [
        min(len(url), 300) / 100,
        min(len(host), 100) / 50,
        min(len(rest), 300) / 100,
        host.count(".") / 5,
        host.count("-") / 4,
        digits_host / max(1, len(host)),
        max(0, len(parts) - reg_parts) / 4 if not ip else 0.0,
        1.0 if ip else 0.0,
        1.0 if scheme == "https" else 0.0,
        1.0 if "@" in url.split("//", 1)[-1].split("/", 1)[0] else 0.0,
        min(rest.count("&") + (1 if "?" in rest else 0), 10) / 5,
        min(rest.split("?")[0].count("/"), 12) / 6,
        entropy(host) / 4.5,
        1.0 if port and port not in (80, 443) else 0.0,
        1.0 if reg in SHORTENERS else 0.0,
        1.0 if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS else 0.0,
        1.0 if host_suffix_match(host, FREE_HOSTING) else 0.0,
        1.0 if "xn--" in host else 0.0,
        min(sum(c.isdigit() for c in label), 8) / 4,
        min(max((len(t) for t in toks), default=0), 40) / 20,
        1.0 if "//" in rest else 0.0,
        min(rest.count("%"), 20) / 10,
        1.0 if path_extension(rest) in DANGEROUS_EXTENSIONS else 0.0,
        min(sum(1 for k in PHISH_KEYWORDS if k in hay), 6) / 3,
        min(sum(1 for k in GAMBLING_URL_TERMS if k in hay), 6) / 3,
        1.0 if find_brand_impersonation(host) else 0.0,
    ]
    return f
