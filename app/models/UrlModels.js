// MODEL: validasi cepat & analisis fallback di browser (mendukung URL maupun tempel teks pesan)
SG.models.Url = (function () {
  var BRANDS = {
    paypal: "paypal.com", google: "google.com", facebook: "facebook.com",
    instagram: "instagram.com", microsoft: "microsoft.com", apple: "apple.com",
    netflix: "netflix.com", shopee: "shopee.co.id", tokopedia: "tokopedia.com",
    gopay: "gopay.co.id", dana: "dana.id", ovo: "ovo.id", bca: "bca.co.id",
    bni: "bni.co.id", bri: "bri.co.id", mandiri: "bankmandiri.co.id",
    bsi: "bankbsi.co.id", telkomsel: "telkomsel.com", pln: "pln.co.id",
  };
  var KEYS = [
    "login", "signin", "verify", "verif", "update", "secure", "account",
    "password", "confirm", "wallet", "bonus", "claim", "hadiah", "otp", "tarif",
  ];
  var GAMBLING = [
    "casino", "slot", "gacor", "togel", "judi", "poker", "betting",
    "sbobet", "maxwin", "jackpot", "baccarat", "roulette", "sportsbook",
  ];
  var TLDS = [
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "zip",
    "icu", "cyou", "buzz", "sbs", "cfd", "vip", "online", "site", "shop",
  ];
  var SHORT = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "s.id", "rb.gy", "shorturl.at"];
  var FREE_HOSTS = ["vercel.app", "github.io", "netlify.app", "pages.dev", "web.app", "firebaseapp.com", "blogspot.com", "trycloudflare.com"];
  var DANGEROUS_EXT = /\.(apk|xapk|exe|scr|msi|bat|cmd|vbs|jar|ps1|hta|dll|iso|dmg)$/i;
  var URL_IN_TEXT = /(https?:\/\/[^\s<>"'()]+|(?:www\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{2,})+(?:\/[^\s<>"'()]*)?)/i;

  function extractUrl(raw) {
    var s = String(raw || "").trim();
    if (!s) return { err: "Masukkan URL atau tempel pesan berisi tautan terlebih dahulu." };
    if (/\s/.test(s)) {
      var m = s.match(URL_IN_TEXT);
      if (!m) return { err: "Tidak ditemukan URL yang valid pada teks tersebut." };
      return { url: m[0].replace(/[.,;:!?)\]}]+$/, ""), extracted: true };
    }
    return { url: s, extracted: false };
  }

  function analyze(raw) {
    var ex = extractUrl(raw);
    if (ex.err) return { err: ex.err };
    var s = ex.url;
    if (/^(javascript|data|file|vbscript):/i.test(s)) {
      return { err: "Skema URL ini tidak dapat diperiksa demi keamanan." };
    }
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = "https://" + s;
    var u;
    try {
      u = new URL(s);
    } catch (e) {
      return { err: "Format URL tidak valid. Contoh: https://contoh.com" };
    }
    if (!/^https?:$/.test(u.protocol)) {
      return { err: "Hanya URL berawalan http:// atau https:// yang dapat diperiksa." };
    }
    var h = u.hostname.toLowerCase();
    var isIP = /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.indexOf(":") !== -1;
    if (!isIP && h.indexOf(".") === -1) {
      return { err: "Nama domain tidak valid. Contoh: https://contoh.com" };
    }
    var parts = h.split("."),
      tld = parts[parts.length - 1];
    var sl = ["co", "ac", "go", "or", "sch", "web", "net", "my"];
    var regN = parts.length > 2 && sl.indexOf(parts[parts.length - 2]) !== -1 && tld.length === 2 ? 3 : 2;
    var reg = parts.slice(-regN).join("."),
      subs = Math.max(0, parts.length - regN);
    var full = u.href,
      I = [];
    var add = function (w, t, sev) {
      I.push({ weight: w, text: t, ok: false, severity: sev || "medium" });
    };

    var isMalware = DANGEROUS_EXT.test(u.pathname);
    if (isMalware) add(52, "Tautan mengarah langsung ke file eksekusi/instalasi berbahaya (.apk/.exe).", "critical");
    if (isIP) add(30, "Menggunakan alamat IP sebagai pengganti nama domain resmi.", "high");
    if (u.protocol === "http:") add(18, "Tidak menggunakan HTTPS, sehingga koneksi tidak terenkripsi.", "medium");
    if (/@/.test(s.replace(/^[a-z]+:\/\//i, "").split("/")[0])) {
      add(28, "Mengandung simbol @ yang dapat menyembunyikan tujuan sebenarnya.", "high");
    }
    if (full.length > 85) add(10, "URL sangat panjang (" + full.length + " karakter).", "low");
    if (!isIP && subs >= 3) add(15, "Memiliki banyak tingkat subdomain (" + subs + " tingkat).", "medium");
    if (h.indexOf("xn--") !== -1) add(26, "Menggunakan karakter internasional (punycode) yang bisa meniru domain lain.", "high");
    if (!isIP && TLDS.indexOf(tld) !== -1) add(16, "Menggunakan akhiran domain ." + tld + " yang sering disalahgunakan.", "medium");
    if (SHORT.indexOf(reg) !== -1) add(32, "Menggunakan layanan pemendek tautan (" + reg + ") sehingga tujuan asli tersembunyi.", "medium");
    if (u.port && ["80", "443"].indexOf(u.port) === -1) add(12, "Menggunakan port tidak lazim (" + u.port + ").", "medium");

    var hay = (h + u.pathname).toLowerCase();
    var hayTokens = hay.split(/[^a-z0-9]+/).filter(Boolean);
    var kw = KEYS.filter(function (k) { return hayTokens.indexOf(k) !== -1; });
    if (kw.length) add(Math.min(38, kw.length * 13), "Memuat kata kunci sensitif phishing: " + kw.join(", ") + ".", "high");

    var isFree = FREE_HOSTS.some(function (f) { return h === f || h.slice(-(f.length + 1)) === "." + f; });
    if (isFree) add(kw.length ? 24 : 10, "Menggunakan layanan hosting publik/gratis yang sering disalahgunakan.", kw.length ? "high" : "low");

    if (!isIP) {
      for (var b in BRANDS) {
        if (h.indexOf(b) !== -1 && reg !== BRANDS[b]) {
          add(38, 'Nama domain menyerupai merek "' + b + '", tetapi bukan domain resminya (' + BRANDS[b] + ").", "critical");
          break;
        }
      }
    }

    var strongGamb = ["casino", "kasino", "togel", "sbobet", "maxwin", "gacor", "sportsbook", "baccarat", "roulette", "slot88", "slotgacor", "judionline", "judol"];
    var gamb = strongGamb.filter(function (g) { return hay.indexOf(g) !== -1; });
    if (!gamb.length) {
      gamb = GAMBLING.filter(function (g) { return hayTokens.indexOf(g) !== -1; });
    }
    return {
      url: full,
      final_url: full,
      redirect_chain: [full],
      extracted_from_text: ex.extracted,
      host: h,
      is_https: u.protocol === "https:",
      is_malware: isMalware,
      link_type: isMalware ? "file_download" : isIP ? "ip_address" : SHORT.indexOf(reg) !== -1 ? "shortlink" : "website",
      url_gambling: gamb,
      indicators: I,
    };
  }

  return { analyze: analyze };
})();
