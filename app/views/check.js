// VIEW: halaman Periksa URL (Input Universal + Contoh Berkategori + Riwayat Lokal)
SG.views.check = function (examples, error, value) {
  var i = SG.views.icon,
    esc = SG.util.esc;
  var history = SG.models.Api.getHistory();

  var exampleButtons = examples
    .map(function (ex) {
      var u = typeof ex === "string" ? ex : ex.url;
      var label = typeof ex === "string" ? "" : ex.label;
      var tone = typeof ex === "string" ? "lo" : ex.tone;
      var shortUrl = u.length > 52 ? u.slice(0, 50) + "…" : u;
      return (
        '<button type="button" class="chip chip-' +
        tone +
        '" data-ex="' +
        esc(u) +
        '">' +
        (label ? '<span class="chip-tag tone-' + tone + '">' + esc(label) + "</span>" : "") +
        "<span>" +
        esc(shortUrl) +
        "</span></button>"
      );
    })
    .join("");

  var historyHtml = "";
  if (history.length) {
    historyHtml =
      '<div class="card history-card anim-fade-in">' +
      '<div class="hist-head">' +
      '<div class="hist-title">' +
      i("history") +
      "<h3>Riwayat Pemeriksaan Terakhir</h3></div>" +
      '<button type="button" class="btn-ghost" data-clear-history>' +
      i("trash") +
      "<span>Bersihkan</span></button>" +
      "</div>" +
      '<div class="hist-list">' +
      history
        .map(function (h) {
          var tone = h.level === "gb" ? "hi" : h.level;
          return (
            '<button type="button" class="hist-item" data-ex="' +
            esc(h.url) +
            '">' +
            '<span class="hist-score tone-' +
            tone +
            '">' +
            esc(h.score) +
            "</span>" +
            '<span class="hist-main"><b class="hist-url">' +
            esc(h.url) +
            "</b><small>" +
            esc(h.tag) +
            " &middot; " +
            esc(h.time || "") +
            "</small></span>" +
            '<span class="hist-go">' +
            i("arrowRight") +
            "</span>" +
            "</button>"
          );
        })
        .join("") +
      "</div>" +
      "</div>";
  }

  return (
    '<div class="wrap pg"><div class="mid">' +
    '<div class="card check anim-slide-down">' +
    '<div class="title-row"><span class="ico">' +
    i("search") +
    "</span><div><h2>Periksa Keamanan Tautan</h2>" +
    '<p class="sub" style="margin-bottom:0">Tempel URL langsung, shortlink, tautan unduhan, atau teks pesan WA/SMS yang berisi link.</p></div></div>' +
    '<form class="field check-field" data-form>' +
    '<span class="lead">' +
    i("link") +
    "</span>" +
    '<input type="text" name="url" value="' +
    esc(value || "") +
    '" aria-label="URL atau pesan yang ingin diperiksa" placeholder="https://contoh.com atau tempel pesan WA..." autocomplete="off">' +
    '<button class="btn"><span>Analisis Link</span>' +
    i("arrowRight") +
    "</button>" +
    "</form>" +
    '<div class="err" role="alert">' +
    esc(error || "") +
    "</div>" +
    '<div class="chips">' +
    "<small>" +
    i("sparkles") +
    "Uji cepat berbagai kategori tautan:</small>" +
    '<div class="chip-grid">' +
    exampleButtons +
    "</div>" +
    "</div>" +
    "</div>" +
    historyHtml +
    "</div></div>"
  );
};
