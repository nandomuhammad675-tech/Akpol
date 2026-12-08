// MODEL: skor risiko 0-100 dan kategori (dipakai pada mode fallback lokal)
SG.models.Risk = (function () {
  var CAT = {
    hi: {
      name: "Risiko Tinggi",
      tag: "Phishing / Berbahaya",
      exp: "URL ini memiliki kombinasi indikator yang umum ditemukan pada situs phishing atau unduhan berbahaya.",
      rec: "Jangan membuka tautan, jangan mengunduh file, dan jangan memasukkan data pribadi atau kode OTP pada situs ini.",
    },
    gb: {
      name: "Risiko Tinggi",
      tag: "Indikasi Perjudian",
      exp: "Terindikasi aktivitas perjudian online berdasarkan pola URL. Situs perjudian berisiko tinggi dan melanggar hukum di Indonesia.",
      rec: "Hindari mengakses atau melakukan transaksi keuangan pada situs perjudian online.",
    },
    md: {
      name: "Risiko Sedang",
      tag: "Waspada",
      exp: "Ditemukan sejumlah sinyal yang perlu diperiksa ulang. Indikator ini belum tentu berbahaya, namun sebaiknya Anda berhati-hati.",
      rec: "Periksa kembali alamat domain resmi dan hindari memasukkan informasi sensitif sebelum yakin keamanannya.",
    },
    lo: {
      name: "Risiko Rendah",
      tag: "Aman / Minim Indikator",
      exp: "Tidak ditemukan indikator mencurigakan yang signifikan pada struktur URL.",
      rec: "Tetap pastikan keaslian alamat website sebelum memasukkan kredensial akun.",
    },
  };

  function build(a) {
    var score = Math.min(
      100,
      a.indicators.reduce(function (s, i) {
        return s + (i.weight || 0);
      }, 0),
    );
    var level = score >= 58 ? "hi" : score >= 28 ? "md" : "lo";
    var threatType = CAT[level].tag;

    if (a.url_gambling && a.url_gambling.length) {
      level = "gb";
      score = Math.max(score, 88);
      threatType = "Perjudian Online";
      a.indicators.unshift({
        ok: false,
        weight: 25,
        severity: "critical",
        text: "URL mengandung kata kunci perjudian: " + a.url_gambling.join(", ") + ".",
      });
    } else if (a.is_malware) {
      level = "hi";
      score = Math.max(score, 88);
      threatType = "Unduhan Berbahaya (Malware / APK)";
    }

    return Object.assign({}, a, CAT[level], {
      tag: threatType,
      threat_type: threatType,
      score: score,
      level: level,
      checkedAt: new Date().toLocaleString("id-ID", {
        dateStyle: "long",
        timeStyle: "short",
      }),
    });
  }

  return { build: build, CAT: CAT };
})();
