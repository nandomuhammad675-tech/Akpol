// MODEL: data konten statis (fitur, cakupan ancaman, langkah, tips, contoh URL)
SG.models.Content = {
  features: [
    {
      icon: "cpu",
      title: "Deteksi Link Apa Pun",
      desc: "Website, shortlink, file .apk/.exe, IP, hingga tempel pesan WA/SMS.",
    },
    {
      icon: "sparkles",
      title: "Multi-Layer AI & LLM",
      desc: "UrlNet Deep Learning, inspeksi halaman live, BERT, & penalaran LLM.",
    },
    {
      icon: "layers",
      title: "Transparan & Terjelaskan",
      desc: "Skor risiko, probabilitas AI, rantai redirect, dan bukti token.",
    },
    {
      icon: "bolt",
      title: "Tetap Aktif Saat Offline",
      desc: "Link mati atau diblokir tetap dapat dinilai secara akurat oleh UrlNet.",
    },
  ],
  coverage: [
    {
      badge: "Phishing",
      tone: "hi",
      title: "Peniruan Merek & Login Palsu",
      desc: "Mendeteksi typosquatting bank/e-wallet, formulir pencurian OTP, hingga domain punycode.",
    },
    {
      badge: "Judi Online",
      tone: "gb",
      title: "Slot Gacor, Togel & Kasino",
      desc: "Mengenali pola domain judi, link alternatif, serta leksikon promosi judi multibahasa.",
    },
    {
      badge: "Malware / APK",
      tone: "hi",
      title: "File Unduhan Berbahaya",
      desc: "Mewaspadai modus undangan nikah/kurir .apk, .exe, dan file biner tersembunyi di header.",
    },
    {
      badge: "Shortlink & Scam",
      tone: "md",
      title: "Redirect & Penipuan Umum",
      desc: "Membongkar tujuan akhir bit.ly/s.id serta mengenali pola investasi bodong dan giveaway palsu.",
    },
  ],
  steps: [
    {
      icon: "link",
      title: "Masukkan URL atau Pesan Berisi Link",
      desc: "Tempel langsung alamat situs atau pesan WhatsApp/SMS — SCAMGUARD otomatis mengekstrak tautannya.",
    },
    {
      icon: "globe",
      title: "Bongkar Redirect & Inspeksi Halaman",
      desc: "Sistem mengikuti rantai redirect secara aman (anti-SSRF), memeriksa sertifikat, tipe file unduhan, dan formulir login.",
    },
    {
      icon: "cpu",
      title: "Analisis Multi-Layer AI & LLM",
      desc: "Menggabungkan Heuristik Leksikal, model AI UrlNet (dilatih pada ribuan domain), konten BERT, serta penalaran mendalam LLM.",
    },
    {
      icon: "shield",
      title: "Skor Risiko, Bukti & Rekomendasi",
      desc: "Menyajikan skor 0–100, grafik probabilitas AI, indikator temuan berprioritas, dan saran tindakan konkret.",
    },
  ],
  tips: [
    {
      icon: "link",
      title: "Jangan Klik Tautan Secara Impulsif",
      desc: "Selalu periksa dulu link dari pesan asing, grup, atau email sebelum membukanya di browser.",
    },
    {
      icon: "search",
      title: "Perhatikan Ejaan Domain & Typosquatting",
      desc: "Penipu sering mengganti huruf dengan angka (mis. paypa1, br1) atau menambah kata seperti -verifikasi.xyz.",
    },
    {
      icon: "download",
      title: "Tolak File .APK dari Luar Toko Resmi",
      desc: "Undangan pernikahan, resi paket, atau tagihan pajak tidak pernah dikirim dalam bentuk aplikasi (.apk).",
    },
    {
      icon: "lock",
      title: "Jaga Kerahasiaan OTP, PIN & Password",
      desc: "Bank dan layanan resmi tidak pernah meminta kode OTP atau PIN melalui tautan formulir web.",
    },
  ],
  examples: [
    { label: "Aman", tone: "lo", url: "https://www.bca.co.id" },
    { label: "Phishing", tone: "hi", url: "https://bca-verifikasi-tarif.xyz/login" },
    { label: "Judi Online", tone: "gb", url: "https://888truecasino.com/free-slots" },
    { label: "Malware APK", tone: "hi", url: "https://undangan-pernikahan-resmi.my.id/undangan.apk" },
    { label: "Shortlink", tone: "md", url: "https://bit.ly/abc123" },
    {
      label: "Pesan WA",
      tone: "hi",
      url: "Selamat! Anda dapat saldo DANA kaget, klaim di https://dana-kaget-gratis.vercel.app/claim",
    },
  ],
  demoUrl: "https://bca-verifikasi-tarif.xyz/login",
  about: [
    "SCAMGUARD adalah platform keamanan web berbasis Multi-Layer AI & LLM untuk mendeteksi potensi ancaman phishing, perjudian online, malware APK, dan penipuan pada tautan apa pun. Proyek ini dikembangkan oleh Tim Akpoll, Politeknik Negeri Jember.",
    "Arsitektur v2 menggabungkan empat lapis pertahanan: (1) Analisis Heuristik & Typosquatting 50+ merek Indonesia/global, (2) Model Deep Learning UrlNet berbasis n-gram karakter & fitur leksikal yang aktif bahkan pada link offline, (3) Inspeksi Halaman Live (rantai redirect, formulir login, unduhan biner, & klasifikasi konten BERT), serta (4) Penalaran ancaman mendalam berbasis LLM (Gemini / OpenAI / Ollama).",
    "Mengedepankan prinsip Explainable AI, setiap hasil pemindaian menampilkan skor risiko, distribusi probabilitas kelas, rincian temuan berprioritas, penyorotan bukti token, serta saran langkah pengamanan.",
  ],
};
