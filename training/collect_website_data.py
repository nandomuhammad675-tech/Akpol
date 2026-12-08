"""Pengumpul konten website yang dibenahi untuk training BERT SCAMGUARD.

Perbaikan dibanding versi lama (collect_website_data_594.py):
  * Menggunakan User-Agent browser normal (versi lama 'SCAMGUARD-ResearchBot/1.0'
    diblokir 403 oleh 129 dari 194 situs phishing).
  * Mengikuti redirect HTTP secara aman (dengan pemeriksaan SSRF di setiap hop)
    karena versi lama menolak 105 situs legit hanya karena redirect 301/302
    (mis. google.com -> www.google.com).
  * Mendukung resume otomatis agar bisa dilanjutkan tanpa mengulang dari awal.
  * Membuang halaman captcha/Cloudflare/domain parkir agar tidak meracuni label.

Jalankan:
  python training/collect_website_data.py --input training/data/source/collected/unique_candidates.csv --output training/data/scraped_content.csv --limit 300
"""
from __future__ import annotations

import argparse
import ipaddress
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from common import DATA_DIR, read_csv, write_csv
from lexicon import CHALLENGE_PATTERNS, PARKED_PATTERNS

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
}

MAX_BYTES = 1_000_000
MAX_REDIRECTS = 5
FIELDS = [
    "url", "final_url", "domain", "category_candidate", "source",
    "title", "meta_description", "text_content", "scrape_status",
    "http_status", "content_type", "error_message", "content_quality", "scraped_at",
]


def _is_safe_host(url: str) -> bool:
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        if host == "localhost" or host.endswith((".localhost", ".local")):
            return False
        for addr in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
            if not ipaddress.ip_address(addr[4][0]).is_global:
                return False
        return True
    except Exception:
        return False


def _safe_get(url: str, timeout: int) -> requests.Response:
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        if not _is_safe_host(current):
            raise ValueError("Host tidak publik / tidak aman")
        resp = requests.get(
            current, headers=HEADERS, timeout=timeout,
            allow_redirects=False, stream=True,
        )
        if 300 <= resp.status_code < 400 and resp.headers.get("Location"):
            nxt = urljoin(current, resp.headers["Location"])
            resp.close()
            current = nxt
            continue
        return resp
    raise ValueError("Terlalu banyak redirect")


def scrape_one(row: dict, timeout: int) -> dict:
    url = (row.get("url") or "").strip()
    out = {
        "url": url,
        "final_url": "",
        "domain": row.get("domain", ""),
        "category_candidate": row.get("category_candidate") or row.get("label", ""),
        "source": row.get("source", ""),
        "title": "",
        "meta_description": "",
        "text_content": "",
        "scrape_status": "failed",
        "http_status": "",
        "content_type": "",
        "error_message": "",
        "content_quality": "failed",
        "scraped_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    resp = None
    try:
        resp = _safe_get(url, timeout)
        out["http_status"] = resp.status_code
        out["final_url"] = resp.url
        out["content_type"] = resp.headers.get("Content-Type", "")
        if resp.status_code >= 400:
            raise ValueError(f"HTTP {resp.status_code}")
        if "html" not in out["content_type"].lower():
            raise ValueError("Bukan HTML")

        raw = bytearray()
        for chunk in resp.iter_content(chunk_size=8192):
            if chunk:
                raw.extend(chunk)
                if len(raw) > MAX_BYTES:
                    break
        html = bytes(raw).decode(resp.encoding or "utf-8", errors="replace")
        soup = BeautifulSoup(html, "html.parser")
        title = soup.title.get_text(" ", strip=True) if soup.title else ""
        meta = soup.find("meta", attrs={"name": "description"}) or soup.find("meta", attrs={"property": "og:description"})
        desc = (meta.get("content") or "").strip() if meta else ""
        for tag in soup(["script", "style", "noscript", "svg"]):
            tag.decompose()
        text = " ".join(soup.get_text(" ", strip=True).split())[:20000]

        out["title"] = title
        out["meta_description"] = desc
        out["text_content"] = text
        out["scrape_status"] = "success"

        head = f"{title} {text[:600]}"
        if CHALLENGE_PATTERNS.search(head):
            out["content_quality"] = "blocked_challenge"
        elif PARKED_PATTERNS.search(head):
            out["content_quality"] = "parked_domain"
        elif len(text) < 150:
            out["content_quality"] = "too_short"
        else:
            out["content_quality"] = "good"
    except Exception as e:
        out["error_message"] = str(e)[:180]
    finally:
        if resp is not None:
            resp.close()
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default=str(DATA_DIR / "source/collected/unique_candidates.csv"))
    ap.add_argument("--output", default=str(DATA_DIR / "scraped_content.csv"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--timeout", type=int, default=12)
    ap.add_argument("--limit", type=int, default=0, help="0 = semua baris")
    args = ap.parse_args()

    out_path = Path(args.output)
    existing = read_csv(out_path)
    done_urls = {r["url"] for r in existing}
    rows = [r for r in read_csv(Path(args.input)) if r.get("url") not in done_urls]
    if args.limit > 0:
        rows = rows[:args.limit]

    print(f"Scraping {len(rows)} URL baru (sudah selesai: {len(done_urls)})...")
    results = list(existing)
    lock = threading.Lock()

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(scrape_one, r, args.timeout) for r in rows]
        for idx, fut in enumerate(as_completed(futs), 1):
            res = fut.result()
            with lock:
                results.append(res)
                if idx % 20 == 0 or idx == len(rows):
                    write_csv(out_path, results, FIELDS)
                    good = sum(1 for r in results if r.get("content_quality") == "good")
                    print(f"  progress {idx}/{len(rows)}  |  total baik: {good}")

    write_csv(out_path, results, FIELDS)
    print("Selesai →", out_path)


if __name__ == "__main__":
    main()
