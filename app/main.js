// Titik masuk aplikasi: pasang event global & jalankan router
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
    if (drawer) {
      var isOpen = drawer.classList.toggle("open");
      toggle.classList.toggle("is-open", isOpen);
      toggle.setAttribute("aria-expanded", String(isOpen));
    }
    return;
  }

  // Tutup menu mobile otomatis saat tautan menu diklik atau tap di luar navbar
  var mobileNav = document.getElementById("mobile-nav");
  if (mobileNav && mobileNav.classList.contains("open")) {
    if (e.target.closest("#mobile-nav a") || !e.target.closest("nav")) {
      mobileNav.classList.remove("open");
      var tBtn = document.querySelector("[data-nav-toggle]");
      if (tBtn) {
        tBtn.classList.remove("is-open");
        tBtn.setAttribute("aria-expanded", "false");
      }
    }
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
