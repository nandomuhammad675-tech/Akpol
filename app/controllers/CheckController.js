// CONTROLLER: form pemeriksaan, animasi scanner live, dan hasil analisis
SG.controllers.Check = {
  form: function () {
    var s = SG.state,
      html = SG.views.check(SG.models.Content.examples, s.error, s.value);
    s.error = null;
    s.value = null;
    return html;
  },
  submit: function (raw) {
    var a = SG.models.Url.analyze(raw);
    if (a.err) {
      SG.state.error = a.err;
      SG.state.value = raw;
      SG.router.go("/periksa", true);
      return;
    }
    SG.router.go("/hasil?url=" + encodeURIComponent(raw));
  },
  result: function (query) {
    var raw = query.url || SG.models.Content.demoUrl;
    var local = SG.models.Url.analyze(raw);
    if (local.err) return SG.views.message(local.err);

    if (SG.state.stepTimer) {
      clearInterval(SG.state.stepTimer);
      SG.state.stepTimer = null;
    }

    var token = (SG.state.token = (SG.state.token || 0) + 1);
    var activeStep = 0;

    function tickSteps() {
      var wrap = document.getElementById("scan-steps");
      if (!wrap || SG.state.token !== token) {
        clearInterval(SG.state.stepTimer);
        SG.state.stepTimer = null;
        return;
      }
      if (activeStep < 3) activeStep++;
      var items = wrap.querySelectorAll(".scan-step-item");
      items.forEach(function (el, idx) {
        el.classList.remove("step-active", "step-pending", "step-done");
        var lead = el.firstElementChild;
        if (idx < activeStep) {
          el.classList.add("step-done");
          if (lead) lead.className = "step-check";
        } else if (idx === activeStep) {
          el.classList.add("step-active");
          if (lead) lead.className = "step-spinner";
        } else {
          el.classList.add("step-pending");
          if (lead) lead.className = "step-dot";
        }
      });
    }

    SG.state.stepTimer = setInterval(tickSteps, 450);

    function show(html) {
      if (SG.state.stepTimer) {
        clearInterval(SG.state.stepTimer);
        SG.state.stepTimer = null;
      }
      if (SG.state.token !== token) return;
      if (location.hash.indexOf("#/hasil") !== 0) return;
      document.getElementById("app").innerHTML = SG.views.layout("/hasil", html);
    }

    SG.models.Api.check(raw).then(
      function (r) {
        show(SG.views.result(r));
      },
      function (e) {
        show(
          SG.views.message(
            (e && e.message) || "Terjadi kesalahan. Silakan coba lagi.",
          ),
        );
      },
    );
    return SG.views.loading(local.url || raw);
  },
};
