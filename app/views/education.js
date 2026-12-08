// VIEW: Edukasi
SG.views.education = function (tips) {
  var i = SG.views.icon,
    esc = SG.util.esc;

  var customShieldLinkIcon =
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" class="i">' +
    '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>' +
    '<g transform="translate(12, 12) scale(0.58) rotate(90) translate(-12, -12)">' +
    '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path>' +
    '<path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>' +
    "</g></svg>";

  return (
    '<div class="wrap pg"><div class="mid"><div class="card anim-slide-down">' +
    '<div class="edu-head"><span class="ico big circle-icon">' +
    customShieldLinkIcon +
    "</span><div><h2>Edukasi Keamanan Digital</h2>" +
    "<p>Kenali modus phishing, situs judi online, dan penipuan file APK sebelum terlambat.</p></div></div>" +
    '<h3>Tips Melindungi Akun &amp; Perangkat Anda</h3><div class="tips">' +
    tips
      .map(function (t) {
        return (
          '<div class="tip"><span class="ico">' +
          i(t.icon) +
          "</span><div><b>" +
          esc(t.title) +
          '</b><span class="d">' +
          esc(t.desc) +
          "</span></div></div>"
        );
      })
      .join("") +
    '</div><div class="ingat">' +
    customShieldLinkIcon +
    '<div><b>Ingat!</b> Jika ragu terhadap sebuah tautan atau pesan hadiah, jangan klik dulu — tempel dan periksa di SCAMGUARD.</div></div>' +
    "</div></div></div>"
  );
};
