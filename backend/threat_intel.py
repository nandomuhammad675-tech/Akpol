"""Mesin Threat Intelligence & Forensik Infrastruktur SCAMGUARD.

Lapisan forensik tingkat lanjut untuk mendeteksi phishing zero-day & domain polos:
  1. Threat Feed Index O(1):
     - Memuat 342.000+ domain blocklist judi lokal & daftar OpenPhish lokal.
     - Opsional sinkronisasi background ke feed publik OpenPhish & URLhaus
       (disimpan di backend/cache/ dengan TTL 6 jam, aman saat offline).
  2. RDAP Domain Age Forensics:
     - Mengambil tanggal registrasi & registrar domain lewat RDAP HTTPS JSON.
     - Mendeteksi domain baru (< 14 hari / < 45 hari) yang sangat khas phishing.
  3. SSL/TLS Certificate & DNS Forensics:
     - Memeriksa validitas sertifikat X.509, issuer, sisa masa berlaku, & DNS.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import requests

from urltools import is_ip, registered_domain

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent
CACHE_DIR = BACKEND_DIR / "cache"
SOURCE_DIR = ROOT_DIR / "training" / "data" / "source" / "raw" / "sources"

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
URLHAUS_FEED_URL = "https://urlhaus.abuse.ch/downloads/text_online/"
FEED_TTL_SECONDS = 6 * 3600

# ── Indeks Threat Feed di Memori (O(1) lookup) ───────────────────────────────

_lock = threading.Lock()
_gambling_domains: set[str] = set()
_phish_urls: set[str] = set()
_phish_hosts: set[str] = set()
_malware_urls: set[str] = set()
_malware_hosts: set[str] = set()
_feed_meta: dict = {
    "gambling_blocklist_count": 0,
    "phish_feed_count": 0,
    "malware_feed_count": 0,
    "live_synced": False,
    "last_sync": None,
}

# Cache memori untuk RDAP & SSL (TTL 6 jam)
_rdap_cache: dict[str, tuple[float, dict]] = {}
_ssl_cache: dict[str, tuple[float, dict]] = {}


def _norm_url_key(url: str) -> str:
    return (url or "").strip().lower().rstrip("/")


def _load_local_feeds() -> None:
    """Muat daftar blocklist lokal (sangat cepat, <150ms, tanpa butuh internet)."""
    g_file = SOURCE_DIR / "gambling_blocklist_raw.txt"
    if g_file.exists():
        try:
            domains = set()
            with open(g_file, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    d = line.split()[-1].lower().rstrip(".")
                    if "." in d and d not in ("localhost", "0.0.0.0"):
                        domains.add(d)
            with _lock:
                _gambling_domains.update(domains)
        except Exception as e:
            print(f"[threat_intel] Gagal baca blocklist judi: {e}")

    op_local = SOURCE_DIR / "openphish_200_candidates.csv"
    if op_local.exists():
        try:
            import csv
            with open(op_local, encoding="utf-8-sig", errors="replace") as f:
                for r in csv.DictReader(f):
                    u = _norm_url_key(r.get("url", ""))
                    if u:
                        _phish_urls.add(u)
                        h = (urlparse(u).hostname or "").lower()
                        if h:
                            _phish_hosts.add(h)
        except Exception as e:
            print(f"[threat_intel] Gagal baca openphish lokal: {e}")

    # Baca cache feed live sebelumnya jika ada
    _ingest_cached_file(CACHE_DIR / "openphish_live.txt", _phish_urls, _phish_hosts)
    _ingest_cached_file(CACHE_DIR / "urlhaus_live.txt", _malware_urls, _malware_hosts)

    with _lock:
        _feed_meta["gambling_blocklist_count"] = len(_gambling_domains)
        _feed_meta["phish_feed_count"] = len(_phish_urls)
        _feed_meta["malware_feed_count"] = len(_malware_urls)

    print(
        f"[threat_intel] Feed lokal dimuat: "
        f"judi={_feed_meta['gambling_blocklist_count']:,} | "
        f"phishing={_feed_meta['phish_feed_count']:,} | "
        f"malware={_feed_meta['malware_feed_count']:,}"
    )


def _ingest_cached_file(path: Path, url_set: set[str], host_set: set[str]) -> bool:
    if not path.exists():
        return False
    try:
        urls, hosts = set(), set()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(("http://", "https://")):
                k = _norm_url_key(line)
                urls.add(k)
                h = (urlparse(k).hostname or "").lower()
                if h:
                    hosts.add(h)
        with _lock:
            url_set.update(urls)
            host_set.update(hosts)
        return True
    except Exception:
        return False


def refresh_live_feeds(force: bool = False) -> dict:
    """Sinkronisasi feed OpenPhish & URLhaus (aman saat offline)."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    targets = [
        (OPENPHISH_FEED_URL, CACHE_DIR / "openphish_live.txt", _phish_urls, _phish_hosts),
        (URLHAUS_FEED_URL, CACHE_DIR / "urlhaus_live.txt", _malware_urls, _malware_hosts),
    ]
    synced_any = False
    for feed_url, cache_path, u_set, h_set in targets:
        try:
            if not force and cache_path.exists():
                age = time.time() - cache_path.stat().st_mtime
                if age < FEED_TTL_SECONDS:
                    synced_any = True
                    continue
            resp = requests.get(
                feed_url,
                headers={"User-Agent": "SCAMGUARD-ThreatIntel/2.0"},
                timeout=8,
            )
            if resp.status_code == 200 and len(resp.text) > 100:
                cache_path.write_text(resp.text, encoding="utf-8")
                _ingest_cached_file(cache_path, u_set, h_set)
                synced_any = True
        except Exception:
            pass

    with _lock:
        _feed_meta["phish_feed_count"] = len(_phish_urls)
        _feed_meta["malware_feed_count"] = len(_malware_urls)
        if synced_any:
            _feed_meta["live_synced"] = True
            _feed_meta["last_sync"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return dict(_feed_meta)


def check_threat_feeds(url: str) -> dict:
    """Pencocokan instan O(1) terhadap seluruh threat feed lokal & live."""
    k = _norm_url_key(url)
    host = (urlparse(k).hostname or "").lower().rstrip(".")
    reg = registered_domain(host) if host and not is_ip(host) else host

    hits: list[dict] = []
    with _lock:
        if k in _malware_urls:
            hits.append({"feed": "URLhaus Malware Feed", "type": "malware", "match": "exact_url"})
        elif host and (host in _malware_hosts):
            hits.append({"feed": "URLhaus Malware Feed", "type": "malware", "match": "host"})

        if k in _phish_urls:
            hits.append({"feed": "OpenPhish Feed", "type": "phishing", "match": "exact_url"})
        elif host and (host in _phish_hosts):
            hits.append({"feed": "OpenPhish Feed", "type": "phishing", "match": "host"})

        if host and (host in _gambling_domains or (reg and reg in _gambling_domains)):
            hits.append({"feed": "Gambling Blocklist (342k)", "type": "online_gambling", "match": "domain"})

    return {
        "matched": len(hits) > 0,
        "hits": hits,
    }


def feed_status() -> dict:
    with _lock:
        return dict(_feed_meta)


# ── RDAP Domain Age & Registrar Forensics ───────────────────────────────────

def _parse_iso(dt_str: str) -> Optional[datetime]:
    if not dt_str:
        return None
    s = dt_str.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def inspect_domain_rdap(host: str, timeout: float = 3.5) -> dict:
    """Cek umur domain & registrar lewat protokol resmi RDAP (cached)."""
    reg = registered_domain(host)
    base = {
        "domain": reg,
        "available": False,
        "created_at": None,
        "expires_at": None,
        "age_days": None,
        "registrar": None,
        "is_newly_registered": False,
        "error": None,
    }
    if not reg or is_ip(host) or "." not in reg:
        base["error"] = "Bukan domain standar"
        return base

    cached = _rdap_cache.get(reg)
    if cached and (time.time() - cached[0]) < 21600:
        return dict(cached[1])

    try:
        resp = requests.get(
            f"https://rdap.org/domain/{reg}",
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": "SCAMGUARD/2.0"},
            timeout=timeout,
            allow_redirects=True,
        )
        if resp.status_code != 200:
            base["error"] = f"RDAP HTTP {resp.status_code}"
            _rdap_cache[reg] = (time.time(), base)
            return base

        data = resp.json()
        created_dt = None
        expires_dt = None
        for ev in data.get("events") or []:
            action = (ev.get("eventAction") or "").lower()
            dt = _parse_iso(ev.get("eventDate") or "")
            if not dt:
                continue
            if action in ("registration", "registered") and (created_dt is None or dt < created_dt):
                created_dt = dt
            elif action == "expiration":
                expires_dt = dt

        registrar = None
        for ent in data.get("entities") or []:
            roles = [r.lower() for r in (ent.get("roles") or [])]
            if "registrar" in roles:
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3]).strip()
                            break
                if not registrar and ent.get("handle"):
                    registrar = str(ent["handle"])
                if registrar:
                    break

        now = datetime.now(timezone.utc)
        age_days = max(0, (now - created_dt).days) if created_dt else None

        base.update({
            "available": created_dt is not None or registrar is not None,
            "created_at": created_dt.date().isoformat() if created_dt else None,
            "expires_at": expires_dt.date().isoformat() if expires_dt else None,
            "age_days": age_days,
            "registrar": registrar[:80] if registrar else None,
            "is_newly_registered": age_days is not None and age_days <= 30,
        })
    except Exception as e:
        base["error"] = type(e).__name__

    _rdap_cache[reg] = (time.time(), base)
    return base


# ── SSL/TLS Certificate & DNS Forensics ─────────────────────────────────────

def inspect_tls_and_dns(host: str, is_https: bool, timeout: float = 3.5) -> dict:
    """Inspeksi resolusi DNS (IP publik/mati) & sertifikat X.509 SSL/TLS."""
    key = f"{host}:{int(is_https)}"
    cached = _ssl_cache.get(key)
    if cached and (time.time() - cached[0]) < 3600:
        return dict(cached[1])

    out = {
        "dns_resolved": False,
        "ip_addresses": [],
        "is_public_ip": False,
        "tls_checked": False,
        "tls_valid": None,
        "tls_issuer": None,
        "tls_subject": None,
        "tls_not_before": None,
        "tls_not_after": None,
        "tls_days_remaining": None,
        "tls_cert_age_days": None,
        "tls_error": None,
    }
    if not host:
        return out

    # 1. DNS resolution
    try:
        infos = socket.getaddrinfo(host, 443 if is_https else 80, type=socket.SOCK_STREAM)
        ips = list(dict.fromkeys(info[4][0] for info in infos))
        out["dns_resolved"] = len(ips) > 0
        out["ip_addresses"] = ips[:4]
        out["is_public_ip"] = all(ipaddress.ip_address(ip).is_global for ip in ips)
    except Exception:
        out["dns_resolved"] = False
        _ssl_cache[key] = (time.time(), out)
        return out

    if not out["is_public_ip"] or not is_https:
        _ssl_cache[key] = (time.time(), out)
        return out

    # 2. Live TLS handshake & X.509 metadata
    out["tls_checked"] = True
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        out["tls_valid"] = True
        if cert:
            issuer_dict = dict(x[0] for x in cert.get("issuer", ()) if x)
            subj_dict = dict(x[0] for x in cert.get("subject", ()) if x)
            out["tls_issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName")
            out["tls_subject"] = subj_dict.get("commonName")

            fmt = "%b %d %H:%M:%S %Y %Z"
            now = datetime.now(timezone.utc)
            if cert.get("notBefore"):
                nb = datetime.strptime(cert["notBefore"], fmt).replace(tzinfo=timezone.utc)
                out["tls_not_before"] = nb.date().isoformat()
                out["tls_cert_age_days"] = max(0, (now - nb).days)
            if cert.get("notAfter"):
                na = datetime.strptime(cert["notAfter"], fmt).replace(tzinfo=timezone.utc)
                out["tls_not_after"] = na.date().isoformat()
                out["tls_days_remaining"] = (na - now).days
    except ssl.SSLCertVerificationError as e:
        out["tls_valid"] = False
        out["tls_error"] = f"Sertifikat SSL tidak valid ({e.verify_message or 'verification failed'})."
    except Exception as e:
        out["tls_error"] = type(e).__name__

    _ssl_cache[key] = (time.time(), out)
    return out


# Muat feed lokal saat modul diimpor & jalankan sinkronisasi live di background
_load_local_feeds()
threading.Thread(target=refresh_live_feeds, daemon=True).start()
