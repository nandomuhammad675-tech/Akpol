// VIEW: kerangka halaman (navbar responsif + status AI live + footer)
SG.views.layout = function (route, content) {
  var nav = [
    ["/", "Beranda"],
    ["/periksa", "Periksa URL"],
    ["/cara-kerja", "Cara Kerja"],
    ["/edukasi", "Edukasi"],
    ["/tentang", "Tentang"],
  ];
  var links = nav
    .map(function (n) {
      return (
        '<a href="#' +
        n[0] +
        '"' +
        (n[0] === route ? ' class="on"' : "") +
        ">" +
        n[1] +
        "</a>"
      );
    })
    .join("");

  var st = SG.state.health;
  var statusClass = "status-checking";
  var statusLabel = "Memeriksa AI...";
  if (st) {
    if (!st.online) {
      statusClass = "status-offline";
      statusLabel = "Mode Lokal";
    } else if (st.llm_enabled) {
      statusClass = "status-llm";
      statusLabel = "AI + LLM Aktif";
    } else if (st.url_ai_loaded) {
      statusClass = "status-online";
      statusLabel = "AI Engine Aktif";
    } else {
      statusClass = "status-online";
      statusLabel = "API Aktif";
    }
  }

  return (
    "<nav>" +
    '<div class="nav">' +
    '<a class="logo" href="#/">' +
    '<span class="logo-mark">' +
    SG.views.icon("shield") +
    "</span>" +
    '<span>SCAMGUARD <small class="ver-tag">AI</small></span>' +
    "</a>" +
    '<div class="links">' +
    links +
    "</div>" +
    '<div class="nav-right">' +
    '<span id="sg-status-pill" class="engine-pill ' +
    statusClass +
    '" title="Status koneksi mesin AI backend"><span class="dot"></span><b>' +
    statusLabel +
    "</b></span>" +
    '<a class="btn nav-btn" href="#/periksa">' +
    SG.views.icon("search") +
    "<span>Cek Link</span></a>" +
    '<button type="button" class="nav-toggle" data-nav-toggle aria-label="Buka menu navigasi">' +
    SG.views.icon("menu") +
    "</button>" +
    "</div>" +
    "</div>" +
    '<div class="mobile-nav" id="mobile-nav">' +
    links +
    "</div>" +
    "</nav>" +
    "<main>" +
    content +
    "</main>" +
    '<footer><div class="wrap foot-grid">' +
    '<div class="foot-brand">' +
    '<p>&copy; 2026 <b>SCAMGUARD</b> &middot; Tim Akpoll &middot; Politeknik Negeri Jember</p>' +
    '<p class="foot-sub">Deteksi Tautan Universal Berbasis UrlNet AI, Inspeksi Live, BERT &amp; LLM</p>' +
    "</div>" +
    '<div class="foot-links">' +
    '<a href="#/periksa">Periksa URL</a>' +
    '<a href="#/cara-kerja">Cara Kerja</a>' +
    '<a href="#/edukasi">Edukasi</a>' +
    '<a href="#/tentang">Tentang</a>' +
    "</div>" +
    "</div></footer>"
  );
};
