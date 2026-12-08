// VIEW: Cara Kerja
SG.views.how = function (steps) {
  var i = SG.views.icon,
    esc = SG.util.esc;
  return (
    '<div class="wrap pg"><div class="mid"><div class="card anim-slide-down">' +
    '<span class="eyebrow">Arsitektur Multi-Layer</span>' +
    "<h2>Bagaimana SCAMGUARD Bekerja?</h2>" +
    '<p class="sub">Setiap tautan — baik online, shortlink, file APK, maupun yang sudah mati — diperiksa melalui 4 lapisan terintegrasi.</p>' +
    '<div class="steps">' +
    steps
      .map(function (s, n) {
        return (
          '<div class="step"><div class="n">' +
          (n + 1) +
          '</div><span class="ico sq">' +
          i(s.icon) +
          "</span><div><b>" +
          esc(s.title) +
          '</b><span class="d">' +
          esc(s.desc) +
          "</span></div></div>"
        );
      })
      .join("") +
    '</div><div class="note-box">' +
    i("zap") +
    "<span>Analisis berjalan otomatis dengan perlindungan anti-SSRF pada setiap rantai redirect.</span></div>" +
    "</div></div></div>"
  );
};
