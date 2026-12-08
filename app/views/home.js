// VIEW: Beranda (Hero AI Modern + Input Universal + Quick Tests + Cakupan Ancaman)
SG.views.home = function (features, coverage, examples) {
  var i = SG.views.icon,
    esc = SG.util.esc;

  var quickExamples = (examples || []).slice(0, 5).map(function (ex) {
    return (
      '<button type="button" class="hero-chip tone-' +
      ex.tone +
      '" data-ex="' +
      esc(ex.url) +
      '">' +
      '<span class="chip-dot"></span>' +
      esc(ex.label) +
      "</button>"
    );
  }).join("");

  var coverageCards = (coverage || []).map(function (c) {
    return (
      '<div class="cov-card">' +
      '<span class="cov-badge tone-' +
      c.tone +
      '">' +
      esc(c.badge) +
      "</span>" +
      "<h3>" +
      esc(c.title) +
      "</h3>" +
      "<p>" +
      esc(c.desc) +
      "</p>" +
      "</div>"
    );
  }).join("");

  return (
    '<section class="hero">' +
    '<div class="hero-grid-bg" aria-hidden="true"></div>' +
    '<div class="wrap hero-inner">' +
    '<div class="hero-copy anim-slide-down">' +
    '<div class="hero-eyebrow">' +
    i("sparkles") +
    "<span>Multi-Layer AI &amp; LLM Link Shield</span>" +
    "</div>" +
    "<h1>Cek Link Apa Pun,<br>Hindari <em>Ancaman</em></h1>" +
    "<p>Tempel alamat website, shortlink, tautan file <code>.apk</code>, atau langsung pesan WhatsApp/SMS. " +
    "SCAMGUARD menganalisis struktur URL, rantai redirect, konten halaman, hingga penalaran AI secara instan.</p>" +
    '<form class="field hero-field" data-form>' +
    '<span class="lead">' +
    i("link") +
    "</span>" +
    '<input type="text" name="url" aria-label="URL atau pesan yang ingin diperiksa" ' +
    'placeholder="Tempel URL atau pesan WA berisi link..." autocomplete="off">' +
    '<button class="btn"><span>Periksa Sekarang</span>' +
    i("arrowRight") +
    "</button>" +
    "</form>" +
    '<div class="hero-quick">' +
    '<span class="quick-lbl">Coba cepat:</span>' +
    quickExamples +
    "</div>" +
    '<div class="safe">' +
    i("shield") +
    "<span>Mendukung pemeriksaan link online maupun offline dengan model AI UrlNet (Akurasi 97%).</span>" +
    "</div>" +
    "</div>" +
    '<div class="hero-visual anim-fade-in">' +
    '<div class="visual-card">' +
    '<div class="vc-top">' +
    '<span class="vc-dots"><i></i><i></i><i></i></span>' +
    '<span class="vc-title">SCAMGUARD LIVE ENGINE</span>' +
    '<span class="vc-live">AKTIF</span>' +
    "</div>" +
    '<svg class="shield" viewBox="0 0 400 245" aria-hidden="true">' +
    "<defs>" +
    '<radialGradient id="gl" cx="50%" cy="48%" r="50%"><stop offset="0" stop-color="#1db7a6" stop-opacity=".35"/><stop offset="1" stop-color="#1db7a6" stop-opacity="0"/></radialGradient>' +
    '<linearGradient id="fr" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1e4d7b"/><stop offset="1" stop-color="#0b2340"/></linearGradient>' +
    "</defs>" +
    '<ellipse cx="200" cy="120" rx="185" ry="105" fill="url(#gl)"/>' +
    '<rect x="78" y="30" width="244" height="172" rx="14" fill="url(#fr)" stroke="rgba(56,225,207,.35)" stroke-width="1.5"/>' +
    '<rect x="92" y="46" width="216" height="140" rx="8" fill="#07182c"/>' +
    '<g stroke="#2a689c" stroke-width="1.2" opacity=".55">' +
    '<line x1="106" y1="70" x2="294" y2="70"/><line x1="106" y1="105" x2="294" y2="105"/><line x1="106" y1="140" x2="294" y2="140"/>' +
    "</g>" +
    '<path d="M200 58 254 78v39c0 30-21 49-54 60-33-11-54-30-54-60V78z" fill="#e6fcf8"/>' +
    '<path d="M200 66 247 83v33c0 26-18 42-47 52-29-10-47-26-47-52V83z" fill="#088a72"/>' +
    '<path d="M200 66 153 83v33c0 26 18 42 47 52z" fill="#1cd3a2"/>' +
    '<g transform="translate(200 116) rotate(-45) scale(2.5) translate(-12 -12)" fill="#FFFFFF">' +
    '<path d="M3.9 12c0-1.71 1.39-3.1 3.1-3.1h4V7H7c-2.76 0-5 2.24-5 5s2.24 5 5 5h4v-1.9H7c-1.71 0-3.1-1.39-3.1-3.1zM8 13h8v-2H8v2zm9-6h-4v1.9h4c1.71 0 3.1 1.39 3.1 3.1s-1.39 3.1-3.1 3.1h-4V17h4c2.76 0 5-2.24 5-5s-2.24-5-5-5z"/>' +
    "</g>" +
    '<rect x="28" y="42" width="96" height="44" rx="10" fill="#ffffff" opacity=".97"/>' +
    '<circle cx="48" cy="64" r="10" fill="#16995a"/><path d="m43.5 64 3 3 5.5-6" stroke="#fff" stroke-width="2.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/>' +
    '<rect x="65" y="55" width="46" height="5" rx="2.5" fill="#0b2a4a"/><rect x="65" y="65" width="32" height="4" rx="2" fill="#94a9c0"/>' +
    '<rect x="274" y="138" width="102" height="46" rx="10" fill="#ffffff" opacity=".97"/>' +
    '<circle cx="295" cy="161" r="10" fill="#e5484d"/><path d="M295 156v5M295 165v1" stroke="#fff" stroke-width="2.4" stroke-linecap="round"/>' +
    '<rect x="312" y="152" width="50" height="5" rx="2.5" fill="#0b2a4a"/><rect x="312" y="162" width="38" height="4" rx="2" fill="#e5484d" opacity=".6"/>' +
    "</svg>" +
    '<div class="vc-metrics">' +
    '<div><strong>97.1%</strong><span>Akurasi AI</span></div>' +
    '<div><strong>5 Layer</strong><span>Deep Forensik</span></div>' +
    '<div><strong>342k+</strong><span>Threat Feeds</span></div>' +
    "</div>" +
    "</div>" +
    "</div>" +
    "</div>" +
    "</section>" +
    '<div class="wrap"><div class="feat">' +
    features
      .map(function (f) {
        return (
          '<div><span class="ico">' +
          i(f.icon) +
          '</span><div class="feat-copy"><b>' +
          esc(f.title) +
          '</b><span class="d">' +
          esc(f.desc) +
          "</span></div></div>"
        );
      })
      .join("") +
    "</div></div>" +
    '<section class="wrap cov-sect">' +
    '<div class="sect-head">' +
    '<span class="eyebrow">Cakupan Deteksi Universal</span>' +
    "<h2>Lindungi Diri dari Berbagai Modus Ancaman</h2>" +
    '<p class="sub">Tidak terbatas pada satu jenis phishing — SCAMGUARD dirancang untuk membaca pola tautan berbahaya apa pun.</p>' +
    "</div>" +
    '<div class="cov-grid">' +
    coverageCards +
    "</div>" +
    "</section>"
  );
};
