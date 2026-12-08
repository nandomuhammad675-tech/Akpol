"""Membangun dataset training yang bersih dari data mentah SCAM GUARD AKPOLL.

Output:
  training/data/url_dataset.csv      → untuk train_url_model.py  (url, label, group, source)
  training/data/content_dataset.csv  → untuk train_bert.py       (url, label, group, title, ...)

Perbaikan dibanding pipeline lama:
  * Memakai SEMUA sumber (Tranco, OpenPhish, Blocklist Judi 342k domain, ACMA,
    data manual 100, data terverifikasi) — bukan cuma 31/38 baris.
  * Label hasil verifikasi manual diprioritaskan di atas label kandidat.
  * Halaman sampah dibuang (captcha/Cloudflare, domain parkir, error 403/404).
  * Label judi yang kontennya tidak mengandung istilah judi sama sekali dibuang
    (mis. domain judi yang kini berisi berita) → mengurangi label noise.
  * Duplikat (URL & isi teks) dihapus, setiap baris punya `group` = domain
    terdaftar untuk split anti-bocor.
  * Augmentasi URL agar model tidak "curang" (mis. legit = selalu domain polos).

Jalankan:  python training/build_datasets.py [--gambling-sample 3000]
"""
from __future__ import annotations

import argparse
import hashlib
import random
from collections import Counter

from common import DATA_DIR, LABELS, SOURCE_DIR, read_csv, write_csv
from lexicon import CHALLENGE_PATTERNS, PARKED_PATTERNS, gambling_score
from urltools import normalize_url, registered_domain, split_url

# Domain legit tambahan (Indonesia & global) untuk memperkaya kelas legitimate.
CURATED_LEGIT = """
kompas.com detik.com tempo.co cnnindonesia.com liputan6.com tribunnews.com kumparan.com
okezone.com sindonews.com antaranews.com republika.co.id idntimes.com suara.com cnbcindonesia.com
tokopedia.com shopee.co.id bukalapak.com lazada.co.id blibli.com tiket.com traveloka.com
gojek.com grab.com dana.id ovo.id bca.co.id klikbca.com bri.co.id bni.co.id bankmandiri.co.id
bankbsi.co.id cimbniaga.co.id danamon.co.id permatabank.com jenius.com btn.co.id ocbc.id
telkomsel.com indihome.co.id xl.co.id im3.id smartfren.com pln.co.id pertamina.com
kemdikbud.go.id kemenkeu.go.id pajak.go.id bpjs-kesehatan.go.id bpjsketenagakerjaan.go.id
kominfo.go.id komdigi.go.id polri.go.id ojk.go.id bi.go.id indonesia.go.id dukcapil.kemendagri.go.id
lapor.go.id bps.go.id kemkes.go.id jember.go.id jatimprov.go.id
ugm.ac.id ui.ac.id itb.ac.id its.ac.id unair.ac.id undip.ac.id ub.ac.id unpad.ac.id ipb.ac.id
polije.ac.id unej.ac.id binus.ac.id telkomuniversity.ac.id uny.ac.id upi.edu
google.com youtube.com gmail.com facebook.com instagram.com whatsapp.com twitter.com x.com
linkedin.com microsoft.com office.com live.com outlook.com apple.com icloud.com amazon.com
netflix.com spotify.com wikipedia.org github.com stackoverflow.com reddit.com medium.com
zoom.us canva.com dropbox.com adobe.com paypal.com stripe.com cloudflare.com mozilla.org
python.org pytorch.org huggingface.co kaggle.com coursera.org udemy.com w3schools.com
bbc.com cnn.com nytimes.com theguardian.com reuters.com nationalgeographic.com
tiktok.com telegram.org discord.com twitch.tv steampowered.com roblox.com
samsung.com xiaomi.com oppo.com vivo.com asus.com lenovo.com hp.com dell.com
jne.co.id jet.co.id posindonesia.co.id sicepat.com dhl.com fedex.com
halodoc.com alodokter.com ruangguru.com zenius.net quipper.com
scamguard-akpol.vercel.app nextjs-blog-starter.vercel.app portfolio-dev.vercel.app
tailwindcss-docs.vercel.app react-demo-app.vercel.app belajar-web.vercel.app
kelas-koding.vercel.app katalog-produk.vercel.app kampus-portal.vercel.app
informasi-publik.vercel.app demo-aplikasi.vercel.app tugas-akhir.vercel.app
docs-project.github.io portfolio-mahasiswa.github.io belajar-python.github.io
catatan-kuliah.github.io web-profil.github.io proyek-akhir.github.io
aplikasi-kasir.netlify.app portofolio-desain.netlify.app kalkulator-online.netlify.app
toko-buku-demo.netlify.app blog-pribadi.pages.dev dokumentasi-api.pages.dev
vern170907-scamguard-akpol.hf.space gradio-demo.hf.space
""".split()

LEGIT_PATHS = [
    "/", "/", "/about", "/id", "/en/", "/search?q=berita+terbaru", "/news/2026/12/artikel-terbaru",
    "/products/12345", "/help", "/contact", "/login", "/account/settings", "/blog/cara-aman-belanja-online",
    "/kategori/teknologi", "/read/2026/11/08/123456/judul-berita", "/watch?v=dQw4w9WgXcQ", "/promo",
    "/user/profile", "/docs/getting-started", "/careers", "/faq", "/signin?redirect=%2Fdashboard",
    "/?feature=ytca", "/?hl=id&gl=ID", "/?utm_source=google&utm_medium=organic", "/?ref=home",
    "/explore?tab=trending&page=2", "/feed?filter=latest", "/videos?sort=popular",
]
GAMBLING_PATHS = [
    "/", "/daftar", "/login", "/slot-gacor", "/link-alternatif", "/promo", "/?ref=vip88",
    "/rtp-live", "/register?referral=bonus", "/game/slot", "/togel/hasil", "/bonus-new-member",
]


def clean_url(u: str) -> str | None:
    try:
        return normalize_url(u)
    except Exception:
        return None


def host_of(u: str) -> str:
    return split_url(u)[1]


def load_blocklist(path, limit: int, seed: int) -> list[str]:
    domains = []
    if not path.exists():
        return domains
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            d = parts[-1].lower()
            if "." in d and d not in ("localhost", "0.0.0.0"):
                domains.append(d)
    rng = random.Random(seed)
    rng.shuffle(domains)
    return domains[:limit]


# ── URL dataset ─────────────────────────────────────────────────────────────

def build_url_dataset(gambling_sample: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    rows: dict[str, dict] = {}

    def add(url: str, label: str, source: str):
        u = clean_url(url)
        if not u or label not in LABELS:
            return
        key = u.rstrip("/").lower()
        if key in rows and rows[key]["label"] != label:
            # Konflik label → prioritaskan label hasil verifikasi manual
            if not source.startswith("verified"):
                return
        rows[key] = {"url": u, "label": label, "group": registered_domain(host_of(u)), "source": source}

    src = SOURCE_DIR
    for r in read_csv(src / "raw/sources/tranco_200_candidates.csv"):
        add(r["url"], "legitimate", "tranco")
    for r in read_csv(src / "raw/sources/openphish_200_candidates.csv"):
        add(r["url"], "phishing", "openphish")
    for r in read_csv(src / "raw/sources/gambling_200_candidates.csv"):
        add(r["url"], "online_gambling", "blocklist_gambling")
    for r in read_csv(src / "raw/scamguard_original_100.csv"):
        cat = r.get("source_category", "")
        if cat in LABELS:
            add(r["url"], cat, "manual_100")
    # URL tujuan akhir (setelah redirect) dari hasil scraping juga valid
    for r in read_csv(src / "collected/website_content_594.csv"):
        if r.get("final_url") and r.get("category_candidate") == "legitimate":
            add(r["final_url"], "legitimate", "tranco_final_url")
    for r in read_csv(src / "processed/dataset_verification_reviewed.csv"):
        if r.get("verification_status") == "valid" and r.get("verified_category") in LABELS:
            add(r["url"], r["verified_category"], "verified_manual")
    for d in CURATED_LEGIT:
        add("https://" + d, "legitimate", "curated_legit")
    for d in load_blocklist(src / "raw/sources/gambling_blocklist_raw.txt", gambling_sample, seed):
        add("https://" + d, "online_gambling", "blocklist_gambling_raw")

    base = list(rows.values())
    aug = []
    for r in base:
        scheme, host, rest = split_url(r["url"])
        if r["label"] == "legitimate":
            # domain resmi juga punya halaman login/akun → model tak boleh bergantung pada kata "login" saja
            for p in rng.sample(LEGIT_PATHS, 2):
                h = host if host.startswith("www.") or rng.random() < 0.5 else "www." + host
                aug.append({**r, "url": f"https://{h}{p}", "source": r["source"] + "+aug"})
        elif r["label"] == "phishing":
            # versi tanpa path: domain phishing tetap phishing walau path-nya pendek
            if rest not in ("", "/"):
                aug.append({**r, "url": f"{scheme}://{host}/", "source": r["source"] + "+aug"})
        elif r["label"] == "online_gambling" and rng.random() < 0.35:
            aug.append({**r, "url": f"https://{host}{rng.choice(GAMBLING_PATHS)}", "source": r["source"] + "+aug"})

    seen = {r["url"].rstrip("/").lower() for r in base}
    for a in aug:
        k = a["url"].rstrip("/").lower()
        if k not in seen:
            seen.add(k)
            base.append(a)
    return base


# ── Content dataset ─────────────────────────────────────────────────────────

def build_content_dataset() -> tuple[list[dict], Counter]:
    src = SOURCE_DIR
    dropped: Counter = Counter()
    out: dict[str, dict] = {}

    def add(r: dict, label: str, source: str, priority: int):
        text = " ".join((r.get("text_content") or "").split())
        title = (r.get("title") or "").strip()
        meta = (r.get("meta_description") or "").strip()
        url = r.get("final_url") or r.get("url") or ""
        if label not in LABELS:
            dropped["label_tidak_valid"] += 1
            return
        if len(text) < 150:
            dropped["teks_terlalu_pendek"] += 1
            return
        head = (title + " " + text[:600])
        if CHALLENGE_PATTERNS.search(head):
            dropped["halaman_captcha/blokir"] += 1
            return
        if PARKED_PATTERNS.search(head):
            dropped["domain_parkir"] += 1
            return
        if label == "online_gambling":
            g, _ = gambling_score(f"{url} {title} {meta} {text}")
            if g < 0.15:
                dropped["label_judi_tanpa_konten_judi"] += 1
                return
        key = hashlib.md5(text[:2000].lower().encode("utf-8")).hexdigest()
        prev = out.get(key)
        if prev and prev["_priority"] >= priority:
            dropped["duplikat"] += 1
            return
        out[key] = {
            "url": url, "label": label, "group": registered_domain(host_of(url)) if url else key,
            "title": title, "meta_description": meta, "text_content": text[:20000],
            "source": source, "_priority": priority,
        }

    # prioritas: verifikasi manual (3) > final 3class (3) > kandidat 38 (2) > scraping 594 (1)
    for r in read_csv(src / "collected/website_content_594.csv"):
        if r.get("scrape_status") == "success":
            add(r, r.get("category_candidate", ""), "scrape_594", 1)
    for r in read_csv(src / "processed/scamguard_candidate_38_provisional.csv"):
        add(r, r.get("category", ""), "candidate_38", 2)
    for r in read_csv(src / "processed/dataset_verification_reviewed.csv"):
        if r.get("verification_status") == "valid":
            add(r, r.get("verified_category", ""), "verified_manual", 3)
    for r in read_csv(src / "final/scamguard_final_3class.csv"):
        add(r, r.get("category", ""), "final_3class", 3)

    rows = list(out.values())
    for r in rows:
        r.pop("_priority", None)
    return rows, dropped


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gambling-sample", type=int, default=2500,
                    help="jumlah domain yang diambil dari blocklist judi 342k")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    print("=" * 60)
    print("SCAMGUARD · BUILD DATASET")
    print("=" * 60)

    url_rows = build_url_dataset(args.gambling_sample, args.seed)
    write_csv(DATA_DIR / "url_dataset.csv", url_rows, ["url", "label", "group", "source"])
    print(f"\n[URL] total {len(url_rows)} baris, {len({r['group'] for r in url_rows})} domain unik")
    for lab, n in Counter(r["label"] for r in url_rows).most_common():
        print(f"   {lab:<17}{n}")

    content_rows, dropped = build_content_dataset()
    write_csv(DATA_DIR / "content_dataset.csv", content_rows,
              ["url", "label", "group", "title", "meta_description", "text_content", "source"])
    print(f"\n[KONTEN] total {len(content_rows)} halaman layak latih")
    for lab, n in Counter(r["label"] for r in content_rows).most_common():
        print(f"   {lab:<17}{n}")
    print("   dibuang:", dict(dropped))
    if min(Counter(r["label"] for r in content_rows).values() or [0]) < 50:
        print("\n   ⚠  Data konten masih sedikit (<50/kelas). Jalankan collect_website_data.py")
        print("      (sudah mengikuti redirect & memakai User-Agent browser) untuk menambah data.")
    print("\nSelesai →", DATA_DIR)


if __name__ == "__main__":
    main()
