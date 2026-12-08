// MODEL: komunikasi dengan backend SCAMGUARD v2 + status health + riwayat lokal
SG.models.Api = (function () {
  var TIMEOUT_MS = 22000;
  var HISTORY_KEY = "sg_scan_history_v2";
  var healthCache = null;

  function resolveBase() {
    if (window.SG_API_BASE && String(window.SG_API_BASE).trim()) {
      return String(window.SG_API_BASE).trim().replace(/\/+$/, "");
    }
    try {
      var saved = localStorage.getItem("sg_api_base");
      if (saved) return saved.replace(/\/+$/, "");
    } catch (e) {}
    // Jika halaman dilayani langsung oleh FastAPI (port 8000 / origin sama), pakai same-origin
    if (
      location.protocol.indexOf("http") === 0 &&
      (location.port === "8000" || location.hostname !== "127.0.0.1" && location.hostname !== "localhost")
    ) {
      return "";
    }
    return "http://127.0.0.1:8000";
  }

  var BASE = resolveBase();

  function toView(d) {
    return {
      url: d.url,
      final_url: d.final_url || d.url,
      redirect_chain: d.redirect_chain || [d.url],
      extracted_from_text: Boolean(d.extracted_from_text),
      link_type: d.link_type || "website",
      is_https: d.is_https !== false,
      accessible: Boolean(d.accessible),
      http_status: d.http_status,
      content_type: d.content_type || "",
      has_login_form: Boolean(d.has_login_form),
      indicators: d.indicators || [],
      name: d.name,
      tag: d.tag,
      threat_type: d.threat_type || d.tag,
      page_title: d.page_title || "",
      exp: d.explanation,
      rec: d.recommendation,
      level: d.level,
      score: d.score,
      source: d.source,
      probabilities: d.probabilities || null,
      forensics: d.forensics || null,
      layers: d.layers || null,
      active_engines: d.active_engines || [],
      latency_ms: d.latency_ms,
      detected_phrases: d.detected_phrases || [],
      evidence: d.evidence || [],
      checkedAt: new Date(d.checkedAt).toLocaleString("id-ID", {
        dateStyle: "long",
        timeStyle: "short",
      }),
    };
  }

  function fallback(raw) {
    var a = SG.models.Url.analyze(raw);
    if (a.err) return Promise.reject({ validation: true, message: a.err });
    var r = SG.models.Risk.build(a);
    r.source = "local";
    r.detected_phrases = a.url_gambling || [];
    r.evidence = [];
    r.layers = null;
    r.probabilities = null;
    r.exp +=
      " (Backend AI tidak terhubung, sehingga pemeriksaan dijalankan dengan mode cadangan lokal di browser.)";
    return Promise.resolve(r);
  }

  // Riwayat pemindaian lokal (maks 6 item terbaru)
  function getHistory() {
    try {
      var raw = localStorage.getItem(HISTORY_KEY);
      var arr = raw ? JSON.parse(raw) : [];
      return Array.isArray(arr) ? arr : [];
    } catch (e) {
      return [];
    }
  }

  function saveHistory(res) {
    try {
      var list = getHistory().filter(function (x) {
        return x.url !== res.url;
      });
      list.unshift({
        url: res.url,
        level: res.level,
        score: res.score,
        tag: res.threat_type || res.tag,
        time: new Date().toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" }),
      });
      localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 6)));
    } catch (e) {}
  }

  function clearHistory() {
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch (e) {}
  }

  function check(raw) {
    var ctrl = new AbortController();
    var timer = setTimeout(function () {
      ctrl.abort();
    }, TIMEOUT_MS);
    return fetch(BASE + "/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: raw }),
      signal: ctrl.signal,
    })
      .then(function (res) {
        clearTimeout(timer);
        if (res.status === 422) {
          return res.json().then(function (j) {
            throw { validation: true, message: j.detail };
          });
        }
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json().then(function (d) {
          var v = toView(d);
          saveHistory(v);
          return v;
        });
      })
      .catch(function (e) {
        clearTimeout(timer);
        if (e && e.validation) throw e;
        return fallback(raw).then(function (v) {
          saveHistory(v);
          return v;
        });
      });
  }

  function health(force) {
    if (healthCache && !force) return Promise.resolve(healthCache);
    var ctrl = new AbortController();
    var timer = setTimeout(function () {
      ctrl.abort();
    }, 3500);
    return fetch(BASE + "/api/health", { signal: ctrl.signal })
      .then(function (res) {
        clearTimeout(timer);
        if (!res.ok) throw new Error("offline");
        return res.json();
      })
      .then(function (d) {
        healthCache = Object.assign({ online: true }, d);
        return healthCache;
      })
      .catch(function () {
        clearTimeout(timer);
        healthCache = { online: false };
        return healthCache;
      });
  }

  function modelInfo() {
    return fetch(BASE + "/api/model-info")
      .then(function (res) {
        return res.ok ? res.json() : null;
      })
      .catch(function () {
        return null;
      });
  }

  return {
    base: BASE,
    check: check,
    health: health,
    modelInfo: modelInfo,
    getHistory: getHistory,
    clearHistory: clearHistory,
  };
})();
