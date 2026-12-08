// CONTROLLER: halaman statis (Beranda, Cara Kerja, Edukasi, Tentang)
SG.controllers.Page = {
  home: function () {
    var c = SG.models.Content;
    return SG.views.home(c.features, c.coverage, c.examples);
  },
  how: function () {
    return SG.views.how(SG.models.Content.steps);
  },
  education: function () {
    return SG.views.education(SG.models.Content.tips);
  },
  about: function () {
    return SG.views.about(SG.models.Content.about);
  },
};
