// VIEW: Tentang & Metrik Model AI Live
SG.views.about = function (paragraphs) {
  var i = SG.views.icon,
    esc = SG.util.esc;
  return (
    '<div class="wrap pg"><div class="mid">' +
    '<div class="card about anim-slide-down">' +
    '<div class="title-row"><span class="ico">' +
    i("shield") +
    "</span><div><h2>Tentang SCAMGUARD</h2>" +
    '<p class="sub" style="margin-bottom:0">Platform Keamanan Web Interaktif Berbasis Multi-Layer AI &amp; LLM.</p></div></div>' +
    '<div class="about-content">' +
    paragraphs
      .map(function (p) {
        return "<p>" + esc(p) + "</p>";
      })
      .join("") +
    "</div>" +
    '<div class="sect" id="model-metrics-sect">' +
    "<h3>Performa Model AI Terlatih</h3>" +
    '<div class="metrics-grid" id="model-metrics-grid">' +
    '<div class="metric-card"><span>Model URL AI</span><b>UrlNet Deep Learning</b><small>Akurasi Uji: 97.1% &middot; Macro-F1: 95.9%</small></div>' +
    '<div class="metric-card"><span>Strategi Validasi</span><b>Domain-Grouped Split</b><small>Anti-kebocoran domain train/test</small></div>' +
    '<div class="metric-card"><span>Integrasi LLM</span><b>Gemini / OpenAI / Ollama</b><small>Aktif otomatis via backend/.env</small></div>' +
    "</div>" +
    "</div>" +
    '<div class="sect team-sect">' +
    "<h3>Tim Pengembang &middot; Akpoll</h3>" +
    '<div class="team-grid">' +
    '<div class="team-card">' +
    '<div class="team-avatar">ADF</div>' +
    '<div class="team-info"><b>Arief Dwi Firmansyah</b><span>Angkatan 2025</span><small>Politeknik Negeri Jember</small></div>' +
    "</div>" +
    '<div class="team-card">' +
    '<div class="team-avatar">DAN</div>' +
    '<div class="team-info"><b>Dicky Ade Novendy</b><span>Angkatan 2025</span><small>Politeknik Negeri Jember</small></div>' +
    "</div>" +
    '<div class="team-card">' +
    '<div class="team-avatar">MVS</div>' +
    '<div class="team-info"><b>Muhammad Vernando S</b><span>Angkatan 2025</span><small>Politeknik Negeri Jember</small></div>' +
    "</div>" +
    "</div>" +
    "</div>" +
    '<div class="sect tech-sect">' +
    "<h3>Arsitektur Teknologi</h3>" +
    '<div class="tech-chips">' +
    '<span class="tech-chip">PyTorch UrlNet Deep Learning</span>' +
    '<span class="tech-chip">Transformer / BERT Content Pipeline</span>' +
    '<span class="tech-chip">LLM Reasoning (Gemini / OpenAI / Ollama)</span>' +
    '<span class="tech-chip">FastAPI Python Backend</span>' +
    '<span class="tech-chip">Safe Redirect &amp; APK Inspector</span>' +
    '<span class="tech-chip">Vanilla JS MVC &amp; Modern CSS</span>' +
    "</div>" +
    "</div>" +
    "</div></div></div>"
  );
};
