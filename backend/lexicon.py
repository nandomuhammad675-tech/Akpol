"""Leksikon kata/frasa untuk analisis konten (judi online, phishing, penipuan).

Bobot: semakin tinggi semakin kuat indikasinya. Pencocokan memakai batas kata
(word boundary) agar tidak salah tangkap, mis. "slot" pada "time slot" tetap
bobot rendah, sedangkan "slot gacor" berbobot tinggi.
"""
from __future__ import annotations

import re

# Frasa promosi judi (kuat) — jarang muncul di situs berita/akademik.
GAMBLING_STRONG = {
    "slot gacor": 10, "situs slot": 9, "judi online": 6, "judi slot": 9,
    "agen slot": 9, "bandar togel": 10, "togel online": 10, "togel": 7,
    "maxwin": 10, "link alternatif": 6, "rtp live": 10, "rtp slot": 10,
    "bocoran slot": 10, "pola gacor": 10, "scatter hitam": 10, "bonus new member": 9,
    "deposit pulsa": 8, "depo 10k": 10, "depo 5k": 10, "min depo": 9,
    "slot88": 10, "slot online": 8, "sbobet": 9, "maxbet": 8, "sportsbook": 7,
    "live casino": 8, "online casino": 8, "casino online": 8, "pragmatic play": 7,
    "pg soft": 7, "mahjong ways": 9, "gates of olympus": 9, "sweet bonanza": 9,
    "starlight princess": 9, "zeus slot": 9, "bandar bola": 9, "taruhan bola": 8,
    "judi bola": 8, "poker online": 7, "domino qq": 9, "dominoqq": 9, "bandarqq": 9,
    "pkv games": 9, "toto macau": 10, "toto 4d": 10, "angka jitu": 6,
    "free spins": 6, "free spin": 5, "welcome bonus": 4, "jackpot progresif": 8,
    "wd kilat": 9, "wd berapapun": 10, "anti rungkad": 10, "gampang menang": 7,
    # multibahasa (data training banyak berisi situs judi asing)
    "cassino online": 8, "apostas": 6, "apuestas": 6, "aposta": 5, "bônus": 3,
    "博彩": 9, "娱乐城": 9, "棋牌": 8, "彩票": 6, "百家乐": 9, "真人视讯": 9, "体育投注": 9,
    "ক্যাসিনো": 8, "বেটিং": 8,
}

# Kata judi (lemah) — bisa muncul di konteks lain, perlu kombinasi.
GAMBLING_WEAK = {
    "slot": 2, "casino": 3, "kasino": 3, "jackpot": 2, "betting": 3, "bet": 1,
    "poker": 2, "baccarat": 4, "roulette": 3, "blackjack": 3, "taruhan": 3,
    "judi": 3, "gacor": 4, "deposit": 1, "withdraw": 1, "spin": 1, "rtp": 2,
    "scatter": 2, "bonus": 1, "jp": 1, "toto": 2, "lottery": 2, "cassino": 3,
}

# Indikasi phishing / rekayasa sosial pada teks halaman.
PHISH_TEXT = {
    "verify your account": 8, "verifikasi akun": 8, "account suspended": 8,
    "akun anda diblokir": 9, "akun anda akan diblokir": 9, "akun anda telah dibekukan": 9,
    "unusual activity": 6, "aktivitas mencurigakan": 6, "confirm your identity": 7,
    "konfirmasi identitas": 7, "update your payment": 8, "perbarui data": 6,
    "enter your password": 6, "masukkan kata sandi": 5, "masukkan pin": 7,
    "masukkan kode otp": 9, "kode otp": 6, "kode verifikasi": 4, "within 24 hours": 6,
    "dalam 24 jam": 6, "security check": 4, "your password": 3, "sign in to continue": 5,
    "login to continue": 5, "re-enter": 4, "restore access": 6, "pulihkan akun": 6,
    "only recipient can view": 9, "provide your email password": 10,
    "request review": 4, "appeal": 3, "account restrictions": 7,
    "tarif transfer": 8, "perubahan tarif": 8, "biaya transaksi baru": 7,
    "seed phrase": 9, "recovery phrase": 9, "connect wallet": 6, "claim airdrop": 8,
}

# Indikasi penipuan umum (investasi bodong, undian, toko palsu, loker palsu).
SCAM_TEXT = {
    "dijamin untung": 9, "profit harian": 8, "keuntungan pasti": 9, "modal kecil untung besar": 9,
    "passive income": 3, "investasi aman": 5, "return 100%": 9, "double your": 7,
    "selamat anda memenangkan": 10, "selamat! anda": 6, "klaim hadiah": 8, "pemenang undian": 9,
    "hadiah utama": 5, "giveaway": 3, "transfer biaya admin": 9, "biaya admin": 4,
    "lowongan kerja": 2, "kerja dari rumah": 4, "like dan subscribe dibayar": 10,
    "tugas harian": 6, "komisi": 2, "diskon 90%": 7, "harga promo terbatas": 4,
    "cod gratis ongkir": 2, "pinjaman tanpa jaminan": 6, "pinjol": 4, "cair dalam": 4,
}

_cache: dict[str, re.Pattern] = {}


def _pattern(phrase: str) -> re.Pattern:
    p = _cache.get(phrase)
    if p is None:
        if re.search(r"[a-z0-9]", phrase):
            p = re.compile(r"(?<![a-z0-9])" + re.escape(phrase) + r"(?![a-z0-9])")
        else:  # aksara non-latin: tanpa batas kata
            p = re.compile(re.escape(phrase))
        _cache[phrase] = p
    return p


def match_lexicon(text: str, lexicon: dict[str, int], max_count: int = 5) -> list[tuple[str, int, int]]:
    """Kembalikan [(frasa, bobot, jumlah_kemunculan)] yang ditemukan di text (lowercase)."""
    found = []
    for phrase, w in lexicon.items():
        n = len(_pattern(phrase).findall(text))
        if n:
            found.append((phrase, w, min(n, max_count)))
    found.sort(key=lambda x: (-x[1], -x[2]))
    return found


def gambling_score(text: str) -> tuple[float, list[str]]:
    """Skor 0..1 indikasi konten judi + daftar frasa yang ditemukan."""
    t = (text or "").lower()
    strong = match_lexicon(t, GAMBLING_STRONG)
    weak = match_lexicon(t, GAMBLING_WEAK)
    raw = sum(w * (1 + 0.25 * (n - 1)) for _, w, n in strong)
    raw += sum(w * (1 + 0.15 * (n - 1)) for _, w, n in weak) * (1.0 if strong else 0.5)
    words = max(50, len(t.split()))
    density = raw / (words ** 0.5)
    score = min(1.0, max(raw / 40, density / 3))
    phrases = [p for p, _, _ in strong] + [p for p, _, _ in weak]
    return round(score, 3), phrases[:10]


def lexicon_score(text: str, lexicon: dict[str, int], scale: float = 20) -> tuple[float, list[str]]:
    t = (text or "").lower()
    found = match_lexicon(t, lexicon, max_count=3)
    raw = sum(w * (1 + 0.2 * (n - 1)) for _, w, n in found)
    return round(min(1.0, raw / scale), 3), [p for p, _, _ in found][:8]


# Pola halaman yang tidak layak dianalisis (challenge bot / parkir / error)
CHALLENGE_PATTERNS = re.compile(
    r"checking your browser|just a moment|attention required|verify you are human|"
    r"enable javascript and cookies|ddos protection by|cf-browser-verification|"
    r"access denied|403 forbidden|captcha",
    re.I,
)
PARKED_PATTERNS = re.compile(
    r"domain (may be|is) for sale|buy this domain|this domain is parked|"
    r"domain parking|parkingcrew|sedo domain|hugedomains|dan\.com|"
    r"related searches|find information, resources and relevant links",
    re.I,
)
