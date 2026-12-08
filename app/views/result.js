// VIEW: Dashboard Hasil Pemeriksaan Multi-Layer AI & LLM + Scanner Interaktif
SG.views.result = function (r) {
  var i = SG.views.icon,
    esc = SG.util.esc,
    C = 2 * Math.PI * 44,
    off = C * (1 - r.score / 100);
  var displayLevel = r.level === "gb" ? "hi" : r.level;

  var sevLabel = {
    critical: "KRITIS",
    high: "TINGGI",
    medium: "SEDANG",
    low: "INFO",
    info: "AMAN",
  };

  var linkTypeLabel = {
    website: "Website Umum",
    shortlink: "Pemendek Tautan",
    file_download: "File Unduhan",
    ip_address: "Alamat IP",
    free_hosting: "Hosting Publik",
    institutional: "Domain Resmi / Institusi",
  };

  // 1. Notice jika URL diekstrak dari pesan teks WA/SMS
  var extractedNotice = r.extracted_from_text
    ? '<div class="info-strip anim-fade-in">' +
      i("sparkles") +
      "<span>URL berhasil diekstrak secara otomatis dari teks pesan yang Anda tempel.</span></div>"
    : "";

  // 2. Rantai Redirect (jika shortlink / berpindah domain)
  var redirectBox = "";
  if (r.redirect_chain && r.redirect_chain.length > 1) {
    redirectBox =
      '<div class="sect anim-fade-in">' +
      "<h3>Rantai Pengalihan (Redirect Chain)</h3>" +
      '<div class="redirect-chain">' +
      r.redirect_chain
        .map(function (hop, idx) {
          return (
            '<div class="hop-item">' +
            '<span class="hop-num">' +
            (idx + 1) +
            "</span>" +
            "<code>" +
            esc(hop) +
            "</code>" +
            (idx === r.redirect_chain.length - 1
              ? '<span class="hop-end">Tujuan Akhir</span>'
              : "") +
            "</div>"
          );
        })
        .join("") +
      "</div></div>";
  }

  // 3. Strip Telemetri Teknis (4 kotak ringkas)
  var liveInfo = r.layers && r.layers.live_inspector ? r.layers.live_inspector : null;
  var httpVal = r.http_status
    ? "HTTP " + r.http_status
    : r.accessible
      ? "Aktif"
      : "Offline / Terblokir";
  var formVal = liveInfo && liveInfo.is_binary_download
    ? "File Biner / APK"
    : r.has_login_form
      ? "Ada Form Login"
      : "Tidak Terdeteksi";

  var telemetryStrip =
    '<div class="telem-grid anim-fade-in">' +
    '<div class="telem-card"><span>Protokol</span><b class="' +
    (r.is_https ? "txt-ok" : "txt-bad") +
    '">' +
    (r.is_https ? "HTTPS (Terenkripsi)" : "HTTP (Tidak Aman)") +
    "</b></div>" +
    '<div class="telem-card"><span>Tipe Tautan</span><b>' +
    esc(linkTypeLabel[r.link_type] || r.link_type) +
    "</b></div>" +
    '<div class="telem-card"><span>Status Halaman</span><b>' +
    esc(httpVal) +
    "</b></div>" +
    '<div class="telem-card"><span>Sinyal Halaman</span><b class="' +
    (liveInfo && liveInfo.is_binary_download ? "txt-bad" : "") +
    '">' +
    esc(formVal) +
    "</b></div>" +
    "</div>";

  // 4. Distribusi Probabilitas AI (UrlNet) & Status Multi-Layer
  var aiBreakdown = "";
  if (r.probabilities || r.layers) {
    var probBars = "";
    if (r.probabilities) {
      var items = [
        { key: "legitimate", label: "Aman (Legitimate)", cls: "bar-lo" },
        { key: "phishing", label: "Phishing / Penipuan", cls: "bar-hi" },
        { key: "online_gambling", label: "Judi Online", cls: "bar-gb" },
      ];
      probBars =
        '<div class="prob-box">' +
        '<div class="prob-head"><b>Distribusi Probabilitas AI (Kalibrasi 5-Layer)</b><small>Gabungan UrlNet AI + Forensik Domain, SSL &amp; DOM</small></div>' +
        items
          .map(function (it) {
            var pct = Math.round((r.probabilities[it.key] || 0) * 100);
            return (
              '<div class="prob-row">' +
              '<div class="prob-lbl"><span>' +
              it.label +
              "</span><b>" +
              pct +
              "%</b></div>" +
              '<div class="prob-track"><div class="prob-fill ' +
              it.cls +
              '" style="width:' +
              pct +
              '%"></div></div>' +
              "</div>"
            );
          })
          .join("") +
        "</div>";
    }

    var layerCards = "";
    if (r.layers) {
      var l = r.layers;
      var llmOn = l.llm && l.llm.active;
      var bertOn = l.bert_content && l.bert_content.active;
      var liveOn = l.live_inspector && l.live_inspector.accessible;
      var tiHit = l.threat_intel && l.threat_intel.matched;
      var infraOn = l.infra_forensics && (l.infra_forensics.rdap_available || l.infra_forensics.tls_valid !== null);
      layerCards =
        '<div class="layer-grid layer-grid-5">' +
        '<div class="layer-chip on"><b>Heuristik URL</b><span>Skor ' +
        esc(l.heuristics ? l.heuristics.score : 0) +
        "/100</span></div>" +
        '<div class="layer-chip ' +
        (tiHit ? "bad" : "on") +
        '"><b>Threat Feeds</b><span>' +
        (tiHit ? "TERDETEKSI!" : "342k+ Bersih") +
        "</span></div>" +
        '<div class="layer-chip ' +
        (l.url_ai && l.url_ai.active ? "on" : "off") +
        '"><b>UrlNet AI</b><span>' +
        (l.url_ai && l.url_ai.active ? "Aktif · 97.1%" : "Tidak aktif") +
        "</span></div>" +
        '<div class="layer-chip ' +
        (liveOn || infraOn ? "on" : "off") +
        '"><b>Forensik Live</b><span>' +
        (liveOn
          ? bertOn
            ? "DOM + RDAP + BERT"
            : "DOM · RDAP · SSL"
          : infraOn
            ? "RDAP &amp; SSL"
            : "Offline Fallback") +
        "</span></div>" +
        '<div class="layer-chip ' +
        (llmOn ? "llm-on" : "off") +
        '"><b>LLM Reasoning</b><span>' +
        (llmOn
          ? esc(l.llm.provider + " · " + l.llm.model)
          : "Opsional (.env)") +
        "</span></div>" +
        "</div>";
    }

    aiBreakdown =
      '<div class="sect anim-fade-in">' +
      "<h3>Analisis 5-Layer AI &amp; Forensik</h3>" +
      probBars +
      layerCards +
      "</div>";
  }

  // 4b. Panel Forensik Infrastruktur, Threat Intel, & DOM/Script Mendalam
  var forensicsPanel = "";
  if (r.forensics) {
    var f = r.forensics;
    var domAgeText = "Tidak tersedia / offline";
    var domAgeCls = "for-neu";
    if (f.domain && f.domain.age_human) {
      domAgeText = f.domain.age_human + (f.domain.created_at ? " (sejak " + f.domain.created_at + ")" : "");
      if (f.domain.is_newly_registered) {
        domAgeCls = "for-bad";
      } else if (f.domain.age_days !== null && f.domain.age_days >= 365) {
        domAgeCls = "for-ok";
      }
    }
    var regSub = f.domain && f.domain.registrar ? "Registrar: " + f.domain.registrar : "Domain: " + (f.domain ? f.domain.registered_domain : "-");

    var sslText = r.is_https ? "HTTPS (Belum dicek)" : "Tidak Menggunakan HTTPS";
    var sslSub = f.ssl_dns && f.ssl_dns.ip_addresses && f.ssl_dns.ip_addresses.length
      ? "IP: " + f.ssl_dns.ip_addresses[0]
      : "DNS belum teresolusi";
    var sslCls = r.is_https ? "for-neu" : "for-warn";
    if (f.ssl_dns && f.ssl_dns.tls_checked) {
      if (f.ssl_dns.tls_valid === true) {
        sslText = "SSL Valid" + (f.ssl_dns.tls_issuer ? " · " + f.ssl_dns.tls_issuer : "");
        sslSub = f.ssl_dns.tls_days_remaining !== null
          ? "Sisa masa berlaku " + f.ssl_dns.tls_days_remaining + " hari"
          : sslSub;
        sslCls = "for-ok";
      } else if (f.ssl_dns.tls_valid === false) {
        sslText = "Sertifikat SSL Tidak Valid!";
        sslSub = f.ssl_dns.tls_error || "Verifikasi gagal";
        sslCls = "for-bad";
      }
    }

    var tfMatched = f.threat_feeds && f.threat_feeds.matched;
    var tfText = tfMatched
      ? "TERDAFTAR (" + f.threat_feeds.hits.map(function (h) { return h.feed; }).join(", ") + ")"
      : "Tidak Terdaftar di Blacklist";
    var tfSub = tfMatched ? "Cocok dengan basis data ancaman aktif" : "OpenPhish · URLhaus · 342k Blocklist Judi";
    var tfCls = tfMatched ? "for-bad" : "for-ok";

    var domAlerts = [];
    if (f.dom) {
      if (f.dom.telegram_exfil) domAlerts.push("Eksfiltrasi Telegram Bot!");
      if (f.dom.discord_exfil) domAlerts.push("Eksfiltrasi Discord Webhook!");
      if (f.dom.brand_content_impersonation) domAlerts.push("Peniruan Merek: " + f.dom.brand_content_impersonation.brand.toUpperCase());
      if (f.dom.external_form_action) domAlerts.push("Form ke Domain Asing");
      if (f.dom.sensitive_fields && f.dom.sensitive_fields.length) domAlerts.push("Input: " + f.dom.sensitive_fields.join(", "));
      if (f.dom.js_obfuscated) domAlerts.push("JS Obfuskasi");
      if (f.dom.hidden_iframe) domAlerts.push("Hidden Iframe Eksternal");
      if (f.dom.meta_refresh_target) domAlerts.push("Meta-Refresh Lintas Domain");
    }
    var domText = domAlerts.length
      ? domAlerts.slice(0, 2).join(" · ")
      : r.accessible
        ? "Bersih (Tidak Ada Skrip Jahat)"
        : "Halaman Tidak Diakses";
    var domSub = domAlerts.length > 2
      ? "+" + (domAlerts.length - 2) + " sinyal forensik lainnya"
      : domAlerts.length
        ? "Terdeteksi pada kode HTML/JavaScript halaman"
        : "Cek eksfiltrasi bot, OTP/PIN, obfuskasi JS, & merek";
    var domCls = domAlerts.length ? "for-bad" : r.accessible ? "for-ok" : "for-neu";

    forensicsPanel =
      '<div class="sect anim-fade-in">' +
      "<h3>Forensik Infrastruktur, Threat Intel &amp; DOM</h3>" +
      '<div class="forensics-grid">' +
      '<div class="for-card ' + domAgeCls + '"><span>Umur Domain (RDAP)</span><b>' + esc(domAgeText) + "</b><small>" + esc(regSub) + "</small></div>" +
      '<div class="for-card ' + sslCls + '"><span>Sertifikat SSL/TLS &amp; DNS</span><b>' + esc(sslText) + "</b><small>" + esc(sslSub) + "</small></div>" +
      '<div class="for-card ' + tfCls + '"><span>Basis Data Ancaman</span><b>' + esc(tfText) + "</b><small>" + esc(tfSub) + "</small></div>" +
      '<div class="for-card ' + domCls + '"><span>Forensik DOM &amp; Script</span><b>' + esc(domText) + "</b><small>" + esc(domSub) + "</small></div>" +
      "</div></div>";
  }

  // 5. Banner Peringatan Perjudian (jika gb)
  var gamblingBanner = "";
  if (r.level === "gb") {
    gamblingBanner =
      '<div class="warn anim-fade-in">' +
      '<div class="warn-title">' +
      i("alert") +
      "<strong>Terindikasi Situs Perjudian Online</strong></div>" +
      (r.detected_phrases && r.detected_phrases.length
        ? '<p>Indikator/frasa terdeteksi: <b>' + esc(r.detected_phrases.join(", ")) + "</b>.</p>"
        : "<p>Pola domain dan model AI mengindikasikan aktivitas perjudian online.</p>") +
      '<span class="warn-note">Situs perjudian ilegal berisiko pencurian saldo/data dan melanggar hukum di Indonesia.</span>' +
      "</div>";
  }

  // 6. Daftar Indikator
  var list = r.indicators.length
    ? r.indicators
        .map(function (x, idx) {
          var isOk = x.ok === true || (x.ok !== false && r.level === "lo");
          var iconName = isOk ? "ok" : "x";
          var itemClass = isOk ? ' class="ok"' : "";
          var sev = x.severity || (isOk ? "info" : "medium");
          var badge = sevLabel[sev] || (isOk ? "AMAN" : "INFO");
          return (
            "<li" +
            itemClass +
            ' style="animation-delay:' +
            idx * 0.05 +
            's">' +
            i(iconName) +
            '<span class="ind-text">' +
            esc(x.text) +
            "</span>" +
            '<span class="sev-pill sev-' +
            (isOk ? "info" : sev) +
            '">' +
            badge +
            "</span>" +
            "</li>"
          );
        })
        .join("")
    : '<li class="ok">' +
      i("ok") +
      '<span class="ind-text">Tidak ditemukan indikator mencurigakan pada struktur URL.</span>' +
      '<span class="sev-pill sev-info">AMAN</span></li>';

  // 7. Evidence & Token Highlighting
  var evidenceSection = "";
  if (r.detected_phrases && r.detected_phrases.length) {
    var subtitle =
      r.level === "lo"
        ? "Token domain & konten representatif yang terverifikasi:"
        : "Kata kunci / frasa berisiko yang ditemukan pada URL atau isi halaman:";
    var tokenPills = r.detected_phrases
      .map(function (phrase) {
        var pillClass = r.level === "lo" ? "token-chip token-safe" : "token-chip token-warn";
        return '<span class="' + pillClass + '">' + esc(phrase) + "</span>";
      })
      .join("");
    evidenceSection =
      '<div class="sect anim-fade-in">' +
      "<h3>Evidence &amp; Token Highlighting</h3>" +
      '<div class="box evidence-box">' +
      '<p class="note" style="margin-bottom:10px">' +
      subtitle +
      "</p>" +
      '<div class="token-container">' +
      tokenPills +
      "</div></div></div>";
  }

  // Label sumber analisis
  var sourceMap = {
    deep5_ai_forensics: "Deep 5-Layer AI & Forensik (RDAP · SSL · DOM · Threat Feeds)",
    "url_ai+threat_feeds": "AI UrlNet + Threat Feeds (342k+)",
    "hybrid_ai+live": "Multi-Layer AI (UrlNet + Inspeksi Live + Heuristik)",
    "url_ai+rules": "AI UrlNet + Heuristik URL",
    local: "Mode Cadangan Lokal (Browser)",
    rules: "Analisis Heuristik URL",
  };
  var sourceText = sourceMap[r.source] || r.source || "Deep 5-Layer AI";
  if (r.source && r.source.indexOf("llm:") !== -1) {
    sourceText = "Deep 5-Layer AI + LLM (" + r.source.split("llm:")[1] + ")";
  }

  var verdictIcon = r.level === "lo" ? "shield" : "alert";

  // Simpan ringkasan untuk tombol Salin
  SG.state.lastSummary =
    "SCAMGUARD AI Report\n" +
    "URL: " + r.url + "\n" +
    "Hasil: " + r.name + " (" + (r.threat_type || r.tag) + ")\n" +
    "Skor Risiko: " + r.score + "/100\n" +
    "Penjelasan: " + r.exp + "\n" +
    "Rekomendasi: " + r.rec;

  return (
    '<div class="wrap pg"><div class="narrow">' +
    '<div class="res-topbar">' +
    '<a class="back" href="#/periksa">&larr; Periksa Tautan Lain</a>' +
    '<button type="button" class="btn-outline" data-copy-report>' +
    i("copy") +
    "<span>Salin Ringkasan</span></button>" +
    "</div>" +
    extractedNotice +
    '<div class="head ' +
    displayLevel +
    ' anim-slide-down">' +
    '<span class="ico">' +
    i(verdictIcon) +
    "</span>" +
    '<div class="t">' +
    "<h2>" +
    esc(r.name) +
    '<span class="tag">' +
    esc(r.threat_type || r.tag) +
    "</span></h2>" +
    '<div class="u">' +
    esc(r.url) +
    "</div>" +
    '<div class="meta-row">' +
    '<span class="note">Diperiksa pada ' +
    esc(r.checkedAt) +
    "</span>" +
    '<span class="source-badge">' +
    esc(sourceText) +
    "</span>" +
    (r.latency_ms ? '<span class="source-badge">' + esc(r.latency_ms) + " ms</span>" : "") +
    "</div></div>" +
    '<div class="ring"><svg viewBox="0 0 108 108">' +
    '<circle cx="54" cy="54" r="44" fill="none" stroke="rgba(0,0,0,.08)" stroke-width="9"/>' +
    '<circle class="ring-fill" cx="54" cy="54" r="44" fill="none" stroke="var(--c)" stroke-width="9" stroke-linecap="round" stroke-dasharray="' +
    C +
    '" stroke-dashoffset="' +
    off +
    '"/>' +
    "</svg><b>" +
    r.score +
    "<small>Skor Risiko<br>" +
    esc(r.name.replace("Risiko ", "")) +
    "</small></b></div></div>" +
    '<div class="body">' +
    telemetryStrip +
    gamblingBanner +
    redirectBox +
    forensicsPanel +
    aiBreakdown +
    '<div class="sect"><h3>Indikator &amp; Temuan</h3><ul class="ind">' +
    list +
    "</ul></div>" +
    '<div class="sect anim-fade-in"><h3>Penjelasan Analisis</h3><div class="box explanation-box">' +
    esc(r.exp) +
    "</div></div>" +
    evidenceSection +
    '<div class="sect"><div class="rekom ' +
    displayLevel +
    '"><h3>Rekomendasi Keamanan</h3><p>' +
    esc(r.rec) +
    "</p></div></div>" +
    "</div></div></div>"
  );
};

// VIEW: Tampilan Scanner Loading Interaktif (berprogres step-by-step)
SG.views.loading = function (url) {
  var esc = SG.util.esc,
    i = SG.views.icon;
  return (
    '<div class="wrap pg"><div class="narrow">' +
    '<a class="back" href="#/periksa">&larr; Kembali</a>' +
    '<div class="card scan-card anim-slide-down">' +
    '<div class="radar-box">' +
    '<div class="radar-circle circle-1"></div>' +
    '<div class="radar-circle circle-2"></div>' +
    '<div class="radar-circle circle-3"></div>' +
    '<div class="radar-sweep"></div>' +
    '<div class="radar-icon">' +
    i("shield") +
    "</div>" +
    "</div>" +
    '<div class="scan-info">' +
    "<h2>Memindai Keamanan Tautan...</h2>" +
    '<p class="sub">Menjalankan analisis multi-layer pada URL, redirect, konten halaman, dan mesin AI.</p>' +
    '<div class="scan-target"><span class="lead-icon">' +
    i("link") +
    "</span><code>" +
    esc(url) +
    "</code></div>" +
    '<div class="scan-steps" id="scan-steps">' +
    '<div class="scan-step-item step-active" data-step="0">' +
    '<span class="step-spinner"></span>' +
    "<span>1. Ekstraksi URL, heuristik &amp; pencocokan Threat Feeds (342k+)</span>" +
    "</div>" +
    '<div class="scan-step-item step-pending" data-step="1">' +
    '<span class="step-dot"></span>' +
    "<span>2. Forensik umur domain (RDAP), DNS &amp; sertifikat SSL/TLS</span>" +
    "</div>" +
    '<div class="scan-step-item step-pending" data-step="2">' +
    '<span class="step-dot"></span>' +
    "<span>3. Bongkar redirect &amp; forensik DOM (OTP/PIN, Telegram Bot, merek)</span>" +
    "</div>" +
    '<div class="scan-step-item step-pending" data-step="3">' +
    '<span class="step-dot"></span>' +
    "<span>4. Inferensi Deep Learning AI (UrlNet) &amp; penalaran LLM</span>" +
    "</div>" +
    "</div>" +
    "</div>" +
    "</div></div></div>"
  );
};

// VIEW: Pesan Error / Notifikasi
SG.views.message = function (text) {
  return (
    '<div class="wrap pg"><div class="narrow"><a class="back" href="#/periksa">&larr; Kembali</a>' +
    '<div class="card anim-fade-in"><p>' +
    SG.util.esc(text) +
    "</p></div></div></div>"
  );
};
