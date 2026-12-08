// Titik masuk aplikasi: pasang event global, cek status AI backend, jalankan router
function updateHealthPill(st) {
  SG.state.health = st;
  var pill = document.getElementById("sg-status-pill");
  if (!pill) return;
  pill.className = "engine-pill";
  var label = "Mode Lokal";
  if (!st || !st.online) {
    pill.classList.add("status-offline");
    label = "Mode Lokal";
  } else if (st.llm_enabled) {
    pill.classList.add("status-llm");
    label = "AI + LLM Aktif";
  } else if (st.url_ai_loaded) {
    pill.classList.add("status-online");
    label = "AI Engine Aktif";
  } else {
    pill.classList.add("status-online");
    label = "API Aktif";
  }
  var b = pill.querySelector("b");
  if (b) b.textContent = label;
}

document.addEventListener("submit", function (e) {
  var f = e.target.closest("form[data-form]");
  if (!f) return;
  e.preventDefault();
  SG.controllers.Check.submit(f.querySelector("input").value);
});

document.addEventListener("click", function (e) {
  var ex = e.target.closest("[data-ex]");
  if (ex) {
    SG.controllers.Check.submit(ex.dataset.ex);
    return;
  }

  var toggle = e.target.closest("[data-nav-toggle]");
  if (toggle) {
    var drawer = document.getElementById("mobile-nav");
    if (drawer) drawer.classList.toggle("open");
    return;
  }

  var clearBtn = e.target.closest("[data-clear-history]");
  if (clearBtn) {
    SG.models.Api.clearHistory();
    SG.router.render();
    return;
  }

  var copyBtn = e.target.closest("[data-copy-report]");
  if (copyBtn && SG.state.lastSummary) {
    var done = function () {
      var span = copyBtn.querySelector("span");
      if (span) {
        var orig = span.textContent;
        span.textContent = "Tersalin!";
        copyBtn.classList.add("copied");
        setTimeout(function () {
          span.textContent = orig;
          copyBtn.classList.remove("copied");
        }, 1800);
      }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(SG.state.lastSummary).then(done, done);
    } else {
      done();
    }
  }
});

window.addEventListener("hashchange", SG.router.render);
SG.router.render();

// Cek koneksi backend AI / LLM secara non-blocking
SG.models.Api.health(true).then(updateHealthPill);
