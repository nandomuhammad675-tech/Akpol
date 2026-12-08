"""Analisis karakteristik URL (heuristik & ekstraksi link universal).

Mampu menangani URL apa pun — termasuk tautan pendek, tautan file unduhan
(.apk/.exe/.zip), alamat IP, punycode, domain hosting gratis, hingga teks
pesan WhatsApp/SMS yang ditempel pengguna (URL diekstrak otomatis).
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from urltools import (
    ARCHIVE_EXTENSIONS,
    BRANDS,
    DANGEROUS_EXTENSIONS,
    FREE_HOSTING,
    GAMBLING_URL_TERMS,
    KNOWN_GOOD_TLD_SUFFIXES,
    PHISH_KEYWORDS,
    SHORTENERS,
    SUSPICIOUS_TLDS,
    InvalidURL,
    entropy,
    find_brand_impersonation,
    host_suffix_match,
    is_ip,
    normalize_url,
    path_extension,
    registered_domain,
    split_url,
    tokens,
)

# Re-export untuk kompatibilitas impor lama
GAMBLING_PHRASES = GAMBLING_URL_TERMS

CATEGORIES = {
    "hi": {
        "name": "Risiko Tinggi",
        "tag": "Berbahaya",
        "explanation": (
            "Tautan ini memiliki kombinasi indikator ancaman yang kuat (seperti peniruan merek, "
            "pola phishing, file unduhan berbahaya, atau indikasi penipuan daring)."
        ),
        "recommendation": (
            "Jangan membuka tautan, jangan mengunduh file, dan jangan memasukkan kata sandi, "
            "kode OTP, PIN, atau data kartu Anda pada halaman ini."
        ),
    },
    "gb": {
        "name": "Risiko Tinggi",
        "tag": "Indikasi Perjudian",
        "explanation": (
            "Tautan atau konten halaman terindikasi mengarah pada aktivitas perjudian online "
            "(slot, togel, kasino, atau taruhan daring)."
        ),
        "recommendation": (
            "Akses situs perjudian online melanggar hukum di Indonesia dan berisiko tinggi "
            "pencurian data/saldo. Hindari mengakses maupun bertransaksi di situs ini."
        ),
    },
    "md": {
        "name": "Risiko Sedang",
        "tag": "Waspada",
        "explanation": (
            "Ditemukan beberapa sinyal yang patut diwaspadai pada struktur tautan atau halaman. "
            "Belum tentu berbahaya, namun diperlukan verifikasi tambahan sebelum dipercaya."
        ),
        "recommendation": (
            "Periksa ulang keaslian domain resmi dan hindari memasukkan informasi sensitif "
            "atau melakukan pembayaran sebelum Anda yakin terhadap situs ini."
        ),
    },
    "lo": {
        "name": "Risiko Rendah",
        "tag": "Aman / Minim Indikator",
        "explanation": (
            "Tidak ditemukan indikator phishing, perjudian online, maupun malware yang signifikan. "
            "Meski demikian, tetap selalu jaga kewaspadaan sebelum membagikan data pribadi."
        ),
        "recommendation": (
            "Tautan terlihat wajar. Pastikan tetap memeriksa alamat domain di bilah browser "
            "sebelum masuk akun atau bertransaksi."
        ),
    },
}

_URL_EXTRACT_RE = re.compile(
    r"(https?://[^\s<>\"'()]+|(?:www\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+(?:/[^\s<>\"'()]*)?)",
    re.I,
)


def extract_url_from_input(raw: str) -> tuple[str, bool]:
    """Ambil URL dari input langsung maupun teks pesan (WhatsApp/SMS/email).

    Return (normalized_url, extracted_from_text).
    """
    s = (raw or "").strip()
    if not s:
        raise InvalidURL("Masukkan URL atau tempel pesan berisi tautan terlebih dahulu.")

    # Jika tidak ada spasi, anggap input adalah URL langsung
    if not re.search(r"\s", s):
        return normalize_url(s), False

    # Jika ada spasi (mis. teks pesan WA/SMS), cari URL di dalamnya
    for match in _URL_EXTRACT_RE.finditer(s):
        candidate = match.group(0).rstrip(".,;:!?)]}")
        try:
            return normalize_url(candidate), True
        except InvalidURL:
            continue

    raise InvalidURL("Tidak ditemukan URL yang valid pada teks yang dimasukkan.")


def level_for(score: int) -> str:
    if score >= 58:
        return "hi"
    if score >= 28:
        return "md"
    return "lo"


def detect_link_type(url: str, host: str, reg: str, ext: str) -> str:
    if ext in DANGEROUS_EXTENSIONS or ext in ARCHIVE_EXTENSIONS:
        return "file_download"
    if is_ip(host):
        return "ip_address"
    if reg in SHORTENERS:
        return "shortlink"
    if host_suffix_match(host, FREE_HOSTING):
        return "free_hosting"
    if host_suffix_match(host, KNOWN_GOOD_TLD_SUFFIXES):
        return "institutional"
    return "website"


def analyze_url(raw: str) -> dict:
    """Analisis heuristik lengkap terhadap URL apa pun."""
    full, extracted_from_text = extract_url_from_input(raw)
    u = urlparse(full)
    scheme, host, rest = split_url(full)
    reg = registered_domain(host)
    ip = is_ip(host)
    parts = host.split(".")
    tld = parts[-1] if parts else ""
    reg_parts = reg.count(".") + 1 if reg else 0
    subs = max(0, len(parts) - reg_parts) if not ip else 0
    ext = path_extension(rest)
    link_type = detect_link_type(full, host, reg, ext)

    ind: list[dict] = []

    def add(weight: int, text: str, category: str = "url", severity: str = "medium"):
        ind.append({"weight": weight, "text": text, "category": category, "severity": severity, "ok": False})

    # 1. File unduhan berbahaya (modus APK undangan/kurir/pajak sangat marak)
    if ext in DANGEROUS_EXTENSIONS:
        add(
            48,
            f"Tautan mengarah langsung ke file eksekusi/instalasi berbahaya ({ext}). "
            "Sangat sering digunakan pada modus penipuan undangan/kurir palsu.",
            "malware",
            "critical",
        )
    elif ext in ARCHIVE_EXTENSIONS:
        add(
            18,
            f"Tautan mengarah ke file arsip ({ext}) yang dapat menyembunyikan malware.",
            "malware",
            "medium",
        )

    # 2. Alamat IP langsung
    if ip:
        add(30, "Menggunakan alamat IP langsung sebagai pengganti nama domain resmi.", "network", "high")

    # 3. Enkripsi protokol
    if scheme == "http":
        add(18, "Tidak menggunakan HTTPS (koneksi tidak terenkripsi).", "protocol", "medium")

    # 4. Authority spoofing (@)
    authority = full.split("//", 1)[-1].split("/", 1)[0]
    if "@" in authority:
        add(28, "Mengandung simbol '@' pada bagian domain untuk menyamarkan tujuan asli.", "spoofing", "high")

    # 5. Peniruan merek / typosquatting (leetspeak + Levenshtein)
    impersonated = find_brand_impersonation(host)
    if impersonated:
        brand, official = impersonated
        add(
            38,
            f'Nama domain menyerupai merek "{brand}", namun bukan domain resminya ({", ".join(official[:2])}).',
            "impersonation",
            "critical",
        )

    # 6. Punycode / Homograph
    if "xn--" in host:
        add(26, "Menggunakan karakter internasional (punycode) yang sering dipakai untuk meniru domain asli.", "spoofing", "high")

    # 7. Pemendek tautan
    if reg in SHORTENERS:
        add(16, f"Menggunakan layanan pemendek tautan ({reg}) sehingga tujuan asli tersembunyi.", "redirect", "medium")

    # 8. Hosting gratis/berbagi + kata kunci sensitif
    free_host = host_suffix_match(host, FREE_HOSTING)
    haystack = (host + rest).lower()
    phish_kw = [k for k in PHISH_KEYWORDS if re.search(r"(?<![a-z0-9])" + re.escape(k) + r"(?![a-z0-9])", haystack)]
    if free_host:
        w = 24 if (phish_kw or impersonated) else 10
        add(
            w,
            f"Menggunakan layanan hosting publik/gratis ({free_host}) yang sering disalahgunakan untuk halaman phishing.",
            "hosting",
            "high" if w >= 20 else "low",
        )

    # 9. TLD mencurigakan
    if not ip and tld in SUSPICIOUS_TLDS:
        add(16, f"Menggunakan ekstensi domain .{tld} yang kerap disalahgunakan untuk situs penipuan/judi.", "domain", "medium")

    # 10. Subdomain bertingkat & panjang URL & entropi
    if not ip and subs >= 3:
        add(15, f"Memiliki banyak tingkat subdomain ({subs} tingkat) yang tidak lazim.", "structure", "medium")
    if len(full) > 85:
        add(10, f"URL sangat panjang ({len(full)} karakter), sering digunakan untuk mengaburkan alamat asli.", "structure", "low")
    if not ip and entropy(reg.split(".")[0]) >= 3.85 and len(reg.split(".")[0]) >= 10:
        add(12, "Nama domain terlihat acak (entropi tinggi), ciri khas domain otomatis penipuan.", "domain", "medium")
    if not ip and reg.split(".")[0].count("-") >= 1 and (phish_kw or reg.split(".")[0].count("-") >= 2):
        add(8, "Nama domain mengandung tanda hubung (-) yang sering digunakan domain tiruan.", "domain", "low")

    # 11. Port tidak lazim
    if u.port and u.port not in (80, 443):
        add(12, f"Menggunakan port jaringan tidak lazim ({u.port}).", "network", "medium")

    # 12. Kata kunci phishing pada URL (kurangi bobot jika domain resmi dikenal)
    is_official_brand = any(
        reg in domains or any(host == d or host.endswith("." + d) for d in domains)
        for domains in BRANDS.values()
    )
    if phish_kw and not is_official_brand:
        w = min(38, len(phish_kw) * 12)
        add(
            w,
            f"URL memuat kata kunci sensitif yang sering dipakai phishing: {', '.join(phish_kw[:6])}.",
            "phishing",
            "high" if w >= 24 else "medium",
        )

    # 13. Kata kunci judi pada URL — dipisah antara istilah judi tegas vs kontekstual
    # Istilah tegas: jarang/tidak pernah muncul di situs normal, boleh dicocokkan substring
    strong_gambling_substr = (
        "casino", "kasino", "cassino", "togel", "sbobet", "maxwin", "gacor",
        "sportsbook", "baccarat", "roulette", "bandarqq", "dominoqq", "slot88",
        "slotgacor", "judionline", "judol", "pragmaticplay", "pgsoft", "toto4d",
        "totomacau", "bandartogel", "agenslot", "situsjudi", "situsslot",
        "rtpslot", "rtplive", "maxbet", "pkvgames", "free-slots", "online-slot",
    )
    # Istilah kontekstual: WAJIB cocok token utuh (bukan substring seperti "bandar" ⊂ "bandara"!)
    context_gambling_tokens = (
        "slot", "slots", "judi", "poker", "betting", "jackpot", "bet",
        "toto", "4d", "bandar", "domino", "rtp", "lottery", "lotto",
        "apuesta", "aposta",
    )
    # Konteks geografis/teknologi yang bukan judi
    non_gambling_bandar = {"lampung", "udara", "aceh", "jaya", "seribegawan", "seri", "khalifah", "malaysia", "utama", "baru"}
    non_gambling_slot = {"memory", "memori", "sim", "sd", "microsd", "usb", "kartu", "time", "waktu", "jadwal", "parking", "parkir", "ram", "ssd", "pcie", "nvme"}

    host_and_path_toks = set(tokens(host + " " + u.path))
    url_gambling_strong = [t for t in strong_gambling_substr if t in haystack]
    url_gambling_context: list[str] = []
    for term in context_gambling_tokens:
        if term not in host_and_path_toks:
            continue
        if term == "bandar" and (host_and_path_toks & non_gambling_bandar):
            continue
        if term in ("slot", "slots") and (host_and_path_toks & non_gambling_slot):
            continue
        if term == "bet" and is_official_brand:
            continue
        if term == "domino" and ("pizza" in host_and_path_toks or reg.startswith("dominos.")):
            continue
        url_gambling_context.append(term)

    url_gambling = list(dict.fromkeys(url_gambling_strong + url_gambling_context))

    return {
        "url": full,
        "host": host,
        "registered_domain": reg,
        "scheme": scheme,
        "is_https": scheme == "https",
        "is_ip": ip,
        "is_official_brand": is_official_brand,
        "is_institutional": bool(host_suffix_match(host, KNOWN_GOOD_TLD_SUFFIXES)),
        "is_shortener": reg in SHORTENERS,
        "file_extension": ext,
        "link_type": link_type,
        "extracted_from_text": extracted_from_text,
        "indicators": ind,
        "phish_keywords": phish_kw,
        "url_gambling": url_gambling,
        "url_gambling_strong": url_gambling_strong,
        "impersonated_brand": impersonated[0] if impersonated else None,
        "rule_score": min(100, sum(i["weight"] for i in ind)),
    }
