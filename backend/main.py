"""SCAMGUARD API v2.5 — Deteksi Link Universal dengan Forensik Mendalam & AI/LLM.

5 Lapisan Analisis Paralel untuk SEMUA jenis tautan:
  1. Heuristik & Typosquatting   (55+ merek ID/global, leetspeak, punycode, APK/EXE, pesan WA)
  2. Threat Intelligence Feeds   (342k+ blocklist judi + OpenPhish + URLhaus live sync)
  3. Forensik Infrastruktur      (Umur domain RDAP, registrar, sertifikat X.509 SSL/TLS, DNS)
  4. Inspeksi DOM/JS & AI Models (UrlNet AI 97.1% acc, BERT konten, eksfiltrasi Telegram/Discord,
                                  input OTP/PIN/CVV/NIK, peniruan merek di judul/konten)
  5. LLM Deep Threat Reasoning   (opsional: Gemini / OpenAI / Groq / DeepSeek / Ollama)

Jalankan:
  cd backend
  python -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
"""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import bert_model
import llm_analyzer
import threat_intel
import url_model
from analyzer import CATEGORIES, InvalidURL, analyze_url, level_for
from urltools import DANGEROUS_EXTENSIONS

BACKEND_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BACKEND_DIR.parent

app = FastAPI(
    title="SCAMGUARD Universal AI/LLM & Deep Forensics API",
    version="2.5.0",
    description="Deteksi phishing, judi online, malware APK, dan penipuan pada link apa pun.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class CheckRequest(BaseModel):
    url: str = Field(..., description="URL langsung atau teks pesan yang mengandung tautan")
    skip_live_fetch: bool = Field(False, description="Lewati inspeksi live (mode cepat offline)")
    use_llm: bool = Field(True, description="Gunakan LLM bila provider terkonfigurasi")


class BatchRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=10)
    skip_live_fetch: bool = False
    use_llm: bool = False


def _merge_indicators(primary: list[dict], extra: list[dict]) -> list[dict]:
    seen = {i["text"] for i in primary}
    merged = list(primary)
    for item in extra:
        if item["text"] not in seen:
            seen.add(item["text"])
            merged.append(item)
    return merged


def _empty_page(a: dict, note: str) -> dict:
    return {
        "url": a["url"],
        "final_url": a["url"],
        "redirect_chain": [a["url"]],
        "title": a["host"],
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
        "fetch_error": note,
    }


def _format_age(days: int) -> str:
    if days >= 365:
        yrs = days // 365
        rem_m = (days % 365) // 30
        return f"{yrs} tahun {rem_m} bulan" if rem_m else f"{yrs} tahun"
    if days >= 30:
        return f"{days // 30} bulan ({days} hari)"
    return f"{days} hari"


def _build_check_result(
    raw_input: str,
    skip_live_fetch: bool = False,
    use_llm: bool = True,
    override_page: dict | None = None,
) -> dict:
    t0 = time.perf_counter()
    a = analyze_url(raw_input)

    # ── Eksekusi Paralel: Live DOM/Redirect + RDAP Umur Domain + SSL/DNS ────
    if override_page is not None:
        page = override_page
        bert_pred = bert_model.classify_content(page)
        rdap = {"domain": a["registered_domain"], "available": False, "age_days": None, "registrar": None, "created_at": None, "expires_at": None, "is_newly_registered": False}
        tls_dns = {"dns_resolved": True, "ip_addresses": [], "is_public_ip": True, "tls_checked": False, "tls_valid": None, "tls_issuer": None, "tls_error": None}
    elif skip_live_fetch:
        page = _empty_page(a, "Mode cepat (tanpa inspeksi halaman live).")
        bert_pred = None
        rdap = {"domain": a["registered_domain"], "available": False, "age_days": None, "registrar": None, "created_at": None, "expires_at": None, "is_newly_registered": False}
        tls_dns = {"dns_resolved": False, "ip_addresses": [], "is_public_ip": False, "tls_checked": False, "tls_valid": None, "tls_issuer": None, "tls_error": None}
    else:
        with ThreadPoolExecutor(max_workers=3) as pool:
            f_page = pool.submit(bert_model.fetch_page_data, a["url"])
            f_rdap = pool.submit(threat_intel.inspect_domain_rdap, a["host"])
            f_tls = pool.submit(threat_intel.inspect_tls_and_dns, a["host"], a["is_https"])
            page = f_page.result()
            rdap = f_rdap.result()
            tls_dns = f_tls.result()
        bert_pred = bert_model.classify_content(page)

    # Jika redirect berpindah domain (shortlink -> tujuan akhir), inspeksi juga domain tujuan!
    final_url = page["final_url"] or a["url"]
    final_analysis = a
    redirected_cross_domain = False
    if final_url != a["url"]:
        try:
            fa = analyze_url(final_url)
            if fa["registered_domain"] != a["registered_domain"]:
                redirected_cross_domain = True
                final_analysis = fa
                if not skip_live_fetch and override_page is None:
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        f_rdap2 = pool.submit(threat_intel.inspect_domain_rdap, fa["host"])
                        f_tls2 = pool.submit(threat_intel.inspect_tls_and_dns, fa["host"], fa["is_https"])
                        rdap = f_rdap2.result()
                        tls_dns = f_tls2.result()
        except InvalidURL:
            pass

    # ── Layer 2: Pencocokan Threat Feed O(1) (342k Judi + OpenPhish + URLhaus)
    feed_orig = threat_intel.check_threat_feeds(a["url"])
    feed_final = threat_intel.check_threat_feeds(final_url) if final_url != a["url"] else feed_orig
    feed_hits = list(feed_orig["hits"])
    for h in feed_final["hits"]:
        if h not in feed_hits:
            feed_hits.append(h)

    indicators = list(a["indicators"])
    if redirected_cross_domain:
        indicators.append({
            "ok": False, "weight": 8, "category": "redirect", "severity": "low",
            "text": f"Tautan mengalihkan ke domain berbeda: {final_analysis['host']}.",
        })
        indicators = _merge_indicators(indicators, final_analysis["indicators"])

    # Indikator Threat Feed
    feed_has_malware = any(h["type"] == "malware" for h in feed_hits)
    feed_has_phishing = any(h["type"] == "phishing" for h in feed_hits)
    feed_has_gambling = any(h["type"] == "online_gambling" for h in feed_hits)

    for h in feed_hits:
        indicators.insert(0, {
            "ok": False,
            "weight": 55,
            "category": "threat_intel",
            "severity": "critical",
            "text": f"Tautan/domain tercatat dalam basis data ancaman [{h['feed']}] ({h['type']}).",
        })

    # Indikator Forensik Infrastruktur (RDAP Umur Domain & SSL/TLS)
    age_days = rdap.get("age_days")
    if age_days is not None and not (final_analysis["is_official_brand"] or final_analysis["is_institutional"]):
        if age_days <= 14:
            indicators.append({
                "ok": False, "weight": 32, "category": "domain_age", "severity": "critical",
                "text": f"Domain baru saja didaftarkan ({_format_age(age_days)} lalu, tgl {rdap['created_at']}) — sangat khas situs phishing zero-day.",
            })
        elif age_days <= 45:
            indicators.append({
                "ok": False, "weight": 18, "category": "domain_age", "severity": "high",
                "text": f"Umur domain masih relatif baru ({_format_age(age_days)}, tgl {rdap['created_at']}).",
            })

    if tls_dns.get("tls_valid") is False:
        indicators.append({
            "ok": False, "weight": 26, "category": "ssl", "severity": "high",
            "text": tls_dns.get("tls_error") or "Sertifikat SSL/TLS situs tidak valid atau kedaluwarsa.",
        })
    elif page["fetch_error"] and "SSL" in page["fetch_error"]:
        indicators.append({
            "ok": False, "weight": 24, "category": "ssl", "severity": "high",
            "text": page["fetch_error"],
        })

    # Indikator Forensik DOM & Script Mendalam
    is_trusted_origin = (
        (final_analysis["is_official_brand"] or final_analysis["is_institutional"])
        and final_analysis["is_https"]
        and not final_analysis["impersonated_brand"]
        and not feed_hits
        and not page["is_binary_download"]
        and not page["external_form_action"]
        and not page["telegram_exfil"]
        and not page["discord_exfil"]
        and page["gambling_score"] < 0.35
    )

    if page["is_binary_download"]:
        fname = f" ({page['download_filename']})" if page["download_filename"] else ""
        indicators.append({
            "ok": False, "weight": 48, "category": "malware", "severity": "critical",
            "text": f"Server mengirimkan file unduhan biner/instalasi{fname} [{page['content_type'] or 'binary'}].",
        })

    if page["telegram_exfil"]:
        indicators.append({
            "ok": False, "weight": 58, "category": "exfiltration", "severity": "critical",
            "text": "Ditemukan skrip eksfiltrasi data ke Telegram Bot API (api.telegram.org/bot) — indikator sangat kuat pencurian kredensial/OTP!",
        })
    if page["discord_exfil"]:
        indicators.append({
            "ok": False, "weight": 55, "category": "exfiltration", "severity": "critical",
            "text": "Ditemukan skrip pengiriman data diam-diam ke Discord Webhook.",
        })

    brand_imp_content = page.get("brand_content_impersonation")
    if brand_imp_content and not is_trusted_origin:
        bname = brand_imp_content["brand"].upper()
        off_str = ", ".join(brand_imp_content.get("official") or [])
        indicators.append({
            "ok": False, "weight": 45, "category": "impersonation", "severity": "critical",
            "text": f'Konten halaman meniru layanan resmi "{bname}" pada domain tidak resmi ({final_analysis["registered_domain"]} ≠ {off_str}).',
        })
    elif page.get("hotlinked_brand") and not is_trusted_origin:
        indicators.append({
            "ok": False, "weight": 22, "category": "impersonation", "severity": "high",
            "text": f'Halaman memuat logo/favicon langsung dari situs resmi "{page["hotlinked_brand"]}".',
        })

    if page["external_form_action"]:
        indicators.append({
            "ok": False, "weight": 36, "category": "phishing", "severity": "critical",
            "text": "Formulir di halaman mengirimkan data ke domain eksternal yang berbeda (ciri kuat phishing).",
        })

    sensitive_fields = page.get("sensitive_fields") or []
    high_risk_fields = [f for f in sensitive_fields if f != "Kata Sandi"]
    if high_risk_fields and not is_trusted_origin:
        indicators.append({
            "ok": False, "weight": 36, "category": "credential_harvest", "severity": "critical",
            "text": f"Halaman meminta input data finansial/rahasia: {', '.join(high_risk_fields)}.",
        })
    elif page["has_login_form"] and not is_trusted_origin:
        if final_analysis["rule_score"] >= 15 or final_analysis["impersonated_brand"] or (age_days is not None and age_days <= 45):
            indicators.append({
                "ok": False, "weight": 24, "category": "phishing", "severity": "high",
                "text": "Halaman meminta kata sandi (form login) pada domain yang mencurigakan/baru.",
            })

    if page.get("js_obfuscated") and not is_trusted_origin:
        indicators.append({
            "ok": False, "weight": 22, "category": "obfuscation", "severity": "high",
            "text": "Skrip halaman disembunyikan dengan obfuskasi JavaScript (eval/atob/unescape).",
        })
    if page.get("hidden_iframe") and not is_trusted_origin:
        indicators.append({
            "ok": False, "weight": 20, "category": "cloaking", "severity": "high",
            "text": "Ditemukan iframe tersembunyi yang memuat sumber dari domain eksternal.",
        })
    if page.get("meta_refresh_target") and not is_trusted_origin:
        indicators.append({
            "ok": False, "weight": 18, "category": "redirect", "severity": "medium",
            "text": f"Halaman melakukan pengalihan otomatis (meta-refresh) ke {page['meta_refresh_target'][:70]}.",
        })
    elif page.get("js_redirect") and not is_trusted_origin:
        indicators.append({
            "ok": False, "weight": 15, "category": "redirect", "severity": "medium",
            "text": "Halaman tipis melakukan pengalihan via skrip JavaScript (teknik cloaking).",
        })

    if page["is_parked_domain"]:
        indicators.append({
            "ok": False, "weight": 12, "category": "domain", "severity": "low",
            "text": "Domain terlihat seperti halaman parkir / dijual (bukan layanan aktif resmi).",
        })

    # Temuan frasa konten (judi, phishing, penipuan umum)
    gambling_phrases = list(dict.fromkeys(
        page["gambling_phrases"] + final_analysis["url_gambling"] + a["url_gambling"]
    ))[:10]
    phish_phrases = page["phish_phrases"][:8]
    scam_phrases = page["scam_phrases"][:8]

    if page["phish_text_score"] >= 0.35 and not is_trusted_origin:
        indicators.append({
            "ok": False, "weight": round(page["phish_text_score"] * 35), "category": "phishing", "severity": "high",
            "text": f"Konten halaman memuat pola rekayasa sosial phishing: {', '.join(phish_phrases[:4])}.",
        })

    if page["scam_text_score"] >= 0.45 and not is_trusted_origin:
        indicators.append({
            "ok": False, "weight": round(page["scam_text_score"] * 34), "category": "scam", "severity": "high",
            "text": f"Konten halaman memuat pola penipuan/iming-iming: {', '.join(scam_phrases[:4])}.",
        })

    # ── Layer 4b: Model AI Berbasis URL (UrlNet) ────────────────────────────
    url_probs = url_model.predict(final_url)
    orig_probs = url_model.predict(a["url"]) if final_url != a["url"] else url_probs
    if url_probs and orig_probs and orig_probs is not url_probs:
        if (orig_probs["phishing"] + orig_probs["online_gambling"]) > (
            url_probs["phishing"] + url_probs["online_gambling"]
        ):
            url_probs = orig_probs

    # ── Layer 5: LLM Deep Threat Reasoning (bila dikonfigurasi) ─────────────
    rule_score = min(100, sum(i["weight"] for i in indicators if not i.get("ok")))
    llm_result = None
    if use_llm:
        llm_result = llm_analyzer.analyze_with_llm({
            "url": a["url"],
            "final_url": final_url,
            "redirect_chain": page["redirect_chain"],
            "link_type": final_analysis["link_type"],
            "is_https": final_analysis["is_https"],
            "accessible": page["accessible"],
            "http_status": page["http_status"],
            "content_type": page["content_type"],
            "has_login_form": page["has_login_form"],
            "external_form_action": page["external_form_action"],
            "sensitive_fields": sensitive_fields,
            "telegram_exfil": page["telegram_exfil"],
            "discord_exfil": page["discord_exfil"],
            "brand_content_impersonation": brand_imp_content,
            "js_obfuscated": page["js_obfuscated"],
            "hidden_iframe": page["hidden_iframe"],
            "threat_feed_hits": feed_hits,
            "domain_age_days": age_days,
            "registrar": rdap.get("registrar"),
            "tls_valid": tls_dns.get("tls_valid"),
            "tls_issuer": tls_dns.get("tls_issuer"),
            "rule_score": rule_score,
            "rule_indicators": indicators,
            "url_ai_probs": url_probs,
            "gambling_score": page["gambling_score"],
            "gambling_phrases": gambling_phrases,
            "phish_text_score": page["phish_text_score"],
            "phish_phrases": phish_phrases,
            "scam_text_score": page["scam_text_score"],
            "scam_phrases": scam_phrases,
            "page_title": page["title"],
            "page_description": page["description"],
            "page_snippet": page["snippet"],
        })

    # ── Fusi 5-Layer ────────────────────────────────────────────────────────
    active_engines = ["heuristics", "threat_intel"]
    if rdap.get("available") or tls_dns.get("tls_checked"):
        active_engines.append("infra_forensics")
    if page["accessible"] or page["is_binary_download"]:
        active_engines.append("dom_forensics")
    if url_probs is not None:
        active_engines.append("url_ai")
    if bert_pred is not None and bert_pred.get("usable"):
        active_engines.append("bert_content")
    if llm_result is not None:
        active_engines.append(f"llm:{llm_result['provider']}")

    is_malware = (
        feed_has_malware
        or final_analysis["file_extension"] in DANGEROUS_EXTENSIONS
        or a["file_extension"] in DANGEROUS_EXTENSIONS
        or page["is_binary_download"]
    )
    has_exfil = page["telegram_exfil"] or page["discord_exfil"]

    url_ai_gambling = (url_probs or {}).get("online_gambling", 0.0)
    url_ai_phishing = (url_probs or {}).get("phishing", 0.0)
    url_ai_legit = (url_probs or {}).get("legitimate", 0.0)
    bert_usable = bert_pred is not None and bert_pred.get("usable")

    content_says_gambling = page["gambling_score"] >= 0.45 and (
        len(page["gambling_phrases"]) >= 2 or page["gambling_score"] >= 0.65
    )
    url_says_gambling_strong = bool(final_analysis.get("url_gambling_strong") or a.get("url_gambling_strong"))
    url_weak_terms = list(dict.fromkeys(final_analysis["url_gambling"] + a["url_gambling"]))
    # Istilah judi kontekstual pada URL (mis. "slot", "bandar", "judi" pada artikel berita/gadget)
    # wajib diverifikasi dengan konten halaman atau AI UrlNet agar tidak false positive!
    if url_says_gambling_strong:
        url_says_gambling = True
    elif url_weak_terms:
        if page["accessible"] and not page["is_challenge_page"]:
            url_says_gambling = page["gambling_score"] >= 0.28
        else:
            url_says_gambling = len(url_weak_terms) >= 2 or url_ai_gambling >= 0.65
    else:
        url_says_gambling = False
    ai_says_gambling = (
        url_ai_gambling >= 0.88
        and not is_trusted_origin
        and (not page["accessible"] or page["gambling_score"] >= 0.20 or url_says_gambling)
    )
    bert_says_gambling = bert_usable and bert_pred["category"] == "online_gambling" and bert_pred["confidence"] >= 0.70

    threat_type = "Situs Sah (Legitimate)"
    level = "lo"
    score = rule_score

    if is_malware:
        level = "hi"
        score = max(92 if feed_has_malware else 86, min(99, rule_score + 25))
        threat_type = "Malware Terkonfirmasi (URLhaus)" if feed_has_malware else "Unduhan Berbahaya (Malware / APK)"

    elif has_exfil:
        level = "hi"
        score = max(94, min(99, rule_score))
        threat_type = "Phishing Kredensial (Eksfiltrasi Bot)"

    elif feed_has_phishing:
        level = "hi"
        score = max(93, min(99, rule_score))
        threat_type = "Phishing Terkonfirmasi (OpenPhish)"

    elif (
        feed_has_gambling
        or content_says_gambling
        or (url_says_gambling and not is_trusted_origin)
        or ai_says_gambling
        or bert_says_gambling
    ):
        level = "gb"
        base_g = max(
            0.94 if feed_has_gambling else 0.0,
            page["gambling_score"],
            url_ai_gambling,
            0.85 if url_says_gambling else 0.78,
        )
        score = max(84, min(98, round(base_g * 100)))
        threat_type = "Perjudian Online (Terdaftar Blocklist)" if feed_has_gambling else "Perjudian Online (Slot / Togel / Kasino)"
        if gambling_phrases:
            for phrase in gambling_phrases[:4]:
                indicators.insert(0, {
                    "ok": False, "weight": 20, "category": "gambling", "severity": "critical",
                    "text": f"Ditemukan indikator/frasa perjudian: '{phrase}'.",
                })
        elif ai_says_gambling and not feed_has_gambling:
            indicators.insert(0, {
                "ok": False, "weight": 25, "category": "gambling", "severity": "high",
                "text": f"Model AI URL mendeteksi pola domain perjudian online ({round(url_ai_gambling * 100)}%).",
            })

    else:
        ai_risk_prob = min(1.0, url_ai_phishing + 0.5 * url_ai_gambling)
        if is_trusted_origin:
            score = min(12, rule_score)
        elif url_probs is not None:
            ai_score = round(ai_risk_prob * 100)
            clean_live_page = (
                page["accessible"]
                and not page["is_challenge_page"]
                and rule_score <= 12
                and not final_analysis["phish_keywords"]
                and not final_analysis["impersonated_brand"]
                and not page["has_login_form"]
                and not high_risk_fields
                and not brand_imp_content
                and page["phish_text_score"] < 0.2
                and page["scam_text_score"] < 0.2
                and not content_says_gambling
            )
            if clean_live_page and tls_dns.get("tls_valid") is not False:
                # Halaman aktif HTTP 200, HTTPS valid, DOM bersih total, tanpa kata kunci phishing:
                # cegah bias domain free-hosting (mis. .vercel.app / .github.io) dari model URL-only
                score = min(22, round(0.80 * rule_score + 0.20 * ai_score))
            elif (
                page["accessible"]
                and not page["is_challenge_page"]
                and rule_score < 15
                and page["phish_text_score"] < 0.2
                and page["scam_text_score"] < 0.2
                and not high_risk_fields
                and not brand_imp_content
            ):
                score = round(0.65 * rule_score + 0.35 * ai_score)
            else:
                blended = round(0.50 * rule_score + 0.50 * ai_score)
                score = max(blended, rule_score) if rule_score >= 45 else blended
        else:
            score = rule_score

        if bert_usable:
            bp = bert_pred["probabilities"]
            bert_risk = round((bp.get("phishing", 0.0) + bp.get("online_gambling", 0.0)) * 100)
            score = round(0.65 * score + 0.35 * bert_risk)

        # Boost untuk temuan forensik kritis (zero-day phishing pada domain polos)
        if brand_imp_content and not is_trusted_origin:
            score = max(score, 86)
        if final_analysis["impersonated_brand"]:
            score = max(score, 78)
        if page["external_form_action"]:
            score = max(score, 84)
        if high_risk_fields and not is_trusted_origin:
            score = max(score, 74)
        if page["scam_text_score"] >= 0.55 and not is_trusted_origin:
            score = max(score, 72)
        if age_days is not None and age_days <= 14 and not is_trusted_origin:
            score = max(score, 52 if rule_score < 45 else 75)
        if a["is_shortener"] and not redirected_cross_domain:
            score = max(score, 34)

        score = max(0, min(100, score))
        level = level_for(score)

        if level == "hi":
            if brand_imp_content:
                threat_type = f"Phishing Peniruan {brand_imp_content['brand'].upper()}"
            elif high_risk_fields:
                threat_type = "Phishing Pencurian Data Finansial / OTP"
            elif page["scam_text_score"] > page["phish_text_score"] and not final_analysis["impersonated_brand"]:
                threat_type = "Indikasi Penipuan / Scam"
            else:
                threat_type = "Phishing & Pencurian Data"
        elif level == "md":
            if a["is_shortener"] and not redirected_cross_domain:
                threat_type = "Tautan Pendek (Tujuan Tersembunyi)"
            elif age_days is not None and age_days <= 30:
                threat_type = "Domain Sangat Baru / Waspada"
            else:
                threat_type = "Mencurigakan / Perlu Verifikasi"
        else:
            threat_type = "Situs Sah (Legitimate)"

    # ── Integrasi LLM jika aktif ────────────────────────────────────────────
    if llm_result is not None:
        llm_cat = llm_result["category"]
        llm_score = llm_result["risk_score"]
        llm_conf = llm_result["confidence"]

        hard_confirmed = is_malware or has_exfil or feed_has_phishing or feed_has_gambling or (
            content_says_gambling and page["gambling_score"] >= 0.70
        )
        if not hard_confirmed:
            # Jika LLM sangat yakin halaman adalah situs sah (mis. artikel berita / toko gadget di bandara)
            # dan bukan blacklist / bukan konten judi kuat, cegah false positive
            if level == "gb" and llm_cat == "legitimate" and llm_conf >= 0.80 and not url_says_gambling_strong and page["gambling_score"] < 0.45:
                score = min(22, llm_score)
                level = level_for(score)
                threat_type = llm_result.get("threat_type") or "Situs Sah (Legitimate)"
                indicators = [i for i in indicators if i.get("category") != "gambling"]
            else:
                w_llm = 0.45 if llm_conf >= 0.75 else 0.30
                if is_trusted_origin and llm_cat == "legitimate":
                    score = min(score, llm_score)
                else:
                    score = max(0, min(100, round((1 - w_llm) * score + w_llm * llm_score)))

                if llm_cat == "online_gambling" and llm_conf >= 0.75:
                    level = "gb"
                    score = max(score, 82)
                elif llm_cat == "malware" and llm_conf >= 0.75:
                    level = "hi"
                    score = max(score, 85)
                else:
                    level = level_for(score)

        if llm_result.get("threat_type") and not hard_confirmed:
            threat_type = llm_result["threat_type"]
        for reason in llm_result.get("reasons", []):
            is_ok_reason = llm_cat == "legitimate" and level == "lo"
            indicators.append({
                "ok": is_ok_reason,
                "weight": 0 if is_ok_reason else 15,
                "category": "llm",
                "severity": "info" if is_ok_reason else "high",
                "text": f"[AI LLM] {reason}",
            })

    # ── Indikator AI & Positif ──────────────────────────────────────────────
    if url_probs is not None and level != "lo":
        top_cls = max(url_probs, key=url_probs.get)
        if top_cls != "legitimate" and url_probs[top_cls] >= 0.65:
            cls_label = "Phishing" if top_cls == "phishing" else "Judi Online"
            indicators.append({
                "ok": False, "weight": 15, "category": "url_ai", "severity": "high",
                "text": f"Model AI URL (UrlNet) memprediksi {cls_label} dengan keyakinan {round(url_probs[top_cls] * 100)}%.",
            })

    if level == "lo":
        pos_indicators = []
        if final_analysis["is_https"]:
            ssl_note = f" (terverifikasi oleh {tls_dns['tls_issuer']})" if tls_dns.get("tls_issuer") else ""
            pos_indicators.append({
                "ok": True, "weight": 0, "category": "protocol", "severity": "info",
                "text": f"Menggunakan protokol enkripsi HTTPS yang aman{ssl_note}.",
            })
        if age_days is not None and age_days >= 365:
            pos_indicators.append({
                "ok": True, "weight": 0, "category": "domain_age", "severity": "info",
                "text": f"Domain sudah terdaftar cukup lama ({_format_age(age_days)}, sejak {rdap['created_at']}).",
            })
        if final_analysis["is_official_brand"] or final_analysis["is_institutional"]:
            pos_indicators.append({
                "ok": True, "weight": 0, "category": "domain", "severity": "info",
                "text": f"Domain teridentifikasi sebagai situs resmi/institusi ({final_analysis['registered_domain']}).",
            })
        if url_probs is not None and url_ai_legit >= 0.50:
            pos_indicators.append({
                "ok": True, "weight": 0, "category": "url_ai", "severity": "info",
                "text": f"Model AI URL menilai tautan sah (Legitimate · keyakinan {round(url_ai_legit * 100)}%).",
            })
        pos_indicators.append({
            "ok": True, "weight": 0, "category": "threat_intel", "severity": "info",
            "text": "Tidak tercatat pada basis data ancaman (OpenPhish, URLhaus, maupun 342k blocklist judi).",
        })
        if page["accessible"] and page["title"] and page["title"] != a["host"]:
            pos_indicators.append({
                "ok": True, "weight": 0, "category": "content", "severity": "info",
                "text": f"Halaman aktif terverifikasi dengan judul: '{page['title'][:90]}'.",
            })
        indicators = pos_indicators + [i for i in indicators if i.get("category") == "llm"]

    cat = CATEGORIES[level]

    if llm_result and llm_result.get("summary"):
        explanation = llm_result["summary"]
    elif has_exfil:
        explanation = (
            "Forensik skrip halaman mendeteksi kode pengiriman data diam-diam ke bot eksternal "
            "(Telegram Bot API / Discord Webhook). Ini merupakan teknik pencurian kredensial/OTP yang sangat berbahaya."
        )
    elif brand_imp_content and level == "hi":
        explanation = (
            f"Halaman ini menyamar sebagai layanan resmi {brand_imp_content['brand'].upper()} "
            f"di domain tidak resmi ({final_analysis['registered_domain']}). Modus ini umum digunakan pada "
            "phishing zero-day untuk mengelabui korban meski nama domainnya terlihat polos."
        )
    elif feed_has_phishing:
        explanation = "Tautan ini tercatat aktif di basis data ancaman phishing (OpenPhish). Hindari mengaksesnya."
    elif is_malware:
        explanation = (
            "Tautan ini teridentifikasi sebagai file unduhan berbahaya (APK/EXE/Malware). "
            "Sangat sering dipakai untuk mencuri OTP perbankan, SMS, dan mengambil alih perangkat."
        )
    elif level == "gb":
        fr = f" Frasa terdeteksi: {', '.join(gambling_phrases[:6])}." if gambling_phrases else ""
        explanation = (
            f"Terindikasi aktivitas perjudian online.{fr} "
            "Situs perjudian online melanggar hukum di Indonesia dan berisiko tinggi penyalahgunaan data maupun saldo."
        )
    elif level == "lo":
        title_str = f' "{page["title"][:70]}"' if page["accessible"] and page["title"] != a["host"] else ""
        explanation = (
            f"Berdasarkan analisis 5-layer (struktur URL, threat feeds, forensik domain/SSL, model AI UrlNet, "
            f"dan inspeksi DOM), tautan{title_str} memiliki tingkat risiko rendah tanpa indikasi phishing, malware, maupun judi online."
        )
    else:
        explanation = cat["explanation"]

    recommendation = (
        llm_result["recommendation"]
        if (llm_result and llm_result.get("recommendation"))
        else cat["recommendation"]
    )

    if level == "gb" and gambling_phrases:
        active_tokens = gambling_phrases
    elif high_risk_fields or phish_phrases or scam_phrases:
        active_tokens = list(dict.fromkeys(high_risk_fields + phish_phrases + scam_phrases + final_analysis["phish_keywords"]))[:10]
    elif final_analysis["phish_keywords"]:
        active_tokens = final_analysis["phish_keywords"] + page["tokens"][:5]
    else:
        active_tokens = page["tokens"] or [final_analysis["registered_domain"]]

    if llm_result:
        source = f"deep5+llm:{llm_result['provider']}"
    elif page["accessible"] or rdap.get("available") or tls_dns.get("tls_checked"):
        source = "deep5_ai_forensics"
    elif url_probs:
        source = "url_ai+threat_feeds"
    else:
        source = "rules"

    elapsed_ms = round((time.perf_counter() - t0) * 1000)

    # Kalibrasi probabilitas akhir agar selaras dengan bukti 5-layer
    # (mencegah situs resmi seperti YouTube/Facebook menampilkan noise softmax URL-only 10-15%)
    calibrated_probs = dict(url_probs) if url_probs else None
    if calibrated_probs is not None:
        if is_trusted_origin and level == "lo":
            calibrated_probs = {"legitimate": 0.99, "phishing": 0.01, "online_gambling": 0.0}
        elif level == "lo" and (
            ((age_days is not None and age_days >= 365) and tls_dns.get("tls_valid") is True and rule_score == 0)
            or (page["accessible"] and not page["is_challenge_page"] and rule_score <= 12 and tls_dns.get("tls_valid") is not False and not page["has_login_form"] and not high_risk_fields and not brand_imp_content)
        ):
            floor_leg = 0.96 if (age_days is not None and age_days >= 365 and rule_score == 0) else max(0.88, round(1.0 - score / 100, 2))
            p_leg = max(calibrated_probs["legitimate"], floor_leg)
            rem = round(1.0 - p_leg, 4)
            p_g = round(min(rem, calibrated_probs["online_gambling"] * 0.25), 4)
            p_p = round(max(0.0, rem - p_g), 4)
            calibrated_probs = {"legitimate": round(p_leg, 4), "phishing": p_p, "online_gambling": p_g}
        elif level == "gb":
            p_g = max(calibrated_probs["online_gambling"], min(0.98, score / 100))
            rem = round(1.0 - p_g, 4)
            p_p = round(rem * 0.6, 4)
            calibrated_probs = {"legitimate": round(max(0.0, rem - p_p), 4), "phishing": p_p, "online_gambling": round(p_g, 4)}
        elif level == "hi" and (has_exfil or brand_imp_content or feed_has_phishing or is_malware):
            p_p = max(calibrated_probs["phishing"], min(0.98, score / 100))
            rem = round(1.0 - p_p, 4)
            calibrated_probs = {"legitimate": round(rem * 0.5, 4), "phishing": round(p_p, 4), "online_gambling": round(rem * 0.5, 4)}

    return {
        "url": a["url"],
        "final_url": final_url,
        "redirect_chain": page["redirect_chain"],
        "extracted_from_text": a["extracted_from_text"],
        "link_type": final_analysis["link_type"],
        "is_https": final_analysis["is_https"],
        "accessible": page["accessible"],
        "http_status": page["http_status"],
        "content_type": page["content_type"],
        "has_login_form": page["has_login_form"],
        "score": score,
        "level": level,
        "name": cat["name"],
        "tag": threat_type if level != "lo" else cat["tag"],
        "threat_type": threat_type,
        "page_title": page["title"],
        "indicators": indicators,
        "explanation": explanation,
        "recommendation": recommendation,
        "detected_phrases": active_tokens,
        "evidence": [{"phrase": t, "snippet": t} for t in active_tokens],
        "probabilities": calibrated_probs,
        "forensics": {
            "threat_feeds": {
                "matched": len(feed_hits) > 0,
                "hits": feed_hits,
            },
            "domain": {
                "registered_domain": final_analysis["registered_domain"],
                "available": rdap.get("available", False),
                "created_at": rdap.get("created_at"),
                "expires_at": rdap.get("expires_at"),
                "age_days": age_days,
                "age_human": _format_age(age_days) if age_days is not None else None,
                "registrar": rdap.get("registrar"),
                "is_newly_registered": rdap.get("is_newly_registered", False),
            },
            "ssl_dns": {
                "dns_resolved": tls_dns.get("dns_resolved", False),
                "ip_addresses": tls_dns.get("ip_addresses", []),
                "tls_checked": tls_dns.get("tls_checked", False),
                "tls_valid": tls_dns.get("tls_valid"),
                "tls_issuer": tls_dns.get("tls_issuer"),
                "tls_not_after": tls_dns.get("tls_not_after"),
                "tls_days_remaining": tls_dns.get("tls_days_remaining"),
                "tls_error": tls_dns.get("tls_error"),
            },
            "dom": {
                "has_login_form": page["has_login_form"],
                "external_form_action": page["external_form_action"],
                "sensitive_fields": sensitive_fields,
                "telegram_exfil": page["telegram_exfil"],
                "discord_exfil": page["discord_exfil"],
                "brand_content_impersonation": brand_imp_content,
                "hotlinked_brand": page.get("hotlinked_brand"),
                "js_obfuscated": page.get("js_obfuscated", False),
                "js_redirect": page.get("js_redirect", False),
                "hidden_iframe": page.get("hidden_iframe", False),
                "meta_refresh_target": page.get("meta_refresh_target"),
            },
        },
        "layers": {
            "heuristics": {
                "score": final_analysis["rule_score"],
                "findings": sum(1 for i in indicators if not i.get("ok")),
            },
            "threat_intel": {
                "matched": len(feed_hits) > 0,
                "feeds_total": threat_intel.feed_status()["gambling_blocklist_count"]
                + threat_intel.feed_status()["phish_feed_count"]
                + threat_intel.feed_status()["malware_feed_count"],
            },
            "url_ai": {
                "active": url_probs is not None,
                "probabilities": url_probs,
            },
            "infra_forensics": {
                "rdap_available": rdap.get("available", False),
                "age_days": age_days,
                "tls_valid": tls_dns.get("tls_valid"),
            },
            "live_inspector": {
                "accessible": page["accessible"],
                "http_status": page["http_status"],
                "redirects": max(0, len(page["redirect_chain"]) - 1),
                "has_login_form": page["has_login_form"],
                "is_binary_download": page["is_binary_download"],
                "fetch_error": page["fetch_error"],
            },
            "bert_content": {
                "active": bert_usable,
                "result": bert_pred,
            },
            "llm": {
                "active": llm_result is not None,
                "provider": (llm_result or {}).get("provider") or llm_analyzer.active_provider().get("provider"),
                "model": (llm_result or {}).get("model") or llm_analyzer.active_provider().get("model"),
                "result": llm_result,
            },
        },
        "active_engines": active_engines,
        "source": source,
        "latency_ms": elapsed_ms,
        "checkedAt": datetime.now(timezone.utc).isoformat(),
    }


# ── API Endpoints ────────────────────────────────────────────────────────────

@app.get("/api/health")
def health():
    llm_info = llm_analyzer.active_provider()
    url_info = url_model.status()
    bert_info = bert_model.status()
    feeds = threat_intel.feed_status()
    return {
        "status": "ok",
        "version": "2.5.0",
        "url_ai_loaded": url_info["loaded"],
        "url_ai": url_info,
        "bert_loaded": bert_info["loaded"],
        "bert_usable": bert_info["usable"],
        "bert": bert_info,
        "threat_feeds": feeds,
        "llm_enabled": llm_info["enabled"],
        "llm": llm_info,
        "device": str(bert_model.DEVICE),
    }


@app.post("/api/threat-feeds/refresh")
def refresh_feeds():
    return {"status": "ok", "threat_feeds": threat_intel.refresh_live_feeds(force=True)}


@app.get("/api/model-info")
def model_info():
    out = {}
    for name, path in (
        ("url_model", BACKEND_DIR / "models" / "url_model" / "evaluation.json"),
        ("bert_content", BACKEND_DIR / "models" / "bert_content" / "evaluation.json"),
        ("bert_legacy_38", BACKEND_DIR / "models" / "bert_category_38_experiment" / "evaluation.json"),
    ):
        if path.exists():
            try:
                out[name] = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                pass
    return {
        "models": out,
        "threat_feeds": threat_intel.feed_status(),
        "llm": llm_analyzer.active_provider(),
    }


@app.post("/api/check")
def check(req: CheckRequest):
    try:
        return _build_check_result(req.url, skip_live_fetch=req.skip_live_fetch, use_llm=req.use_llm)
    except InvalidURL as e:
        raise HTTPException(status_code=422, detail=str(e))


@app.post("/api/batch")
def check_batch(req: BatchRequest):
    results = []
    for raw in req.urls:
        try:
            results.append(_build_check_result(raw, skip_live_fetch=req.skip_live_fetch, use_llm=req.use_llm))
        except InvalidURL as e:
            results.append({"url": raw, "error": str(e), "level": "invalid"})
    return {"count": len(results), "results": results}


# ── Layani Frontend Statis langsung dari http://127.0.0.1:8000 ──────────────

if (FRONTEND_DIR / "app").is_dir():
    app.mount("/app", StaticFiles(directory=str(FRONTEND_DIR / "app")), name="app")
if (FRONTEND_DIR / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIR / "assets")), name="assets")


@app.get("/")
def serve_index():
    index_file = FRONTEND_DIR / "index.html"
    if index_file.exists():
        return FileResponse(str(index_file))
    return {"service": "SCAMGUARD API", "docs": "/docs"}
