// Apply appearance preferences before first paint (prevents a flash).
(function () {
  var d = document.documentElement, ls = localStorage;
  ls.removeItem("soc-theme"); ls.removeItem("soc-palette"); // left by versions with a theme or palette picker
  d.dataset.density = ls.getItem("soc-density") || "normal";
  d.dataset.fs = ls.getItem("soc-fs") || "m";
  d.dataset.cb = ls.getItem("soc-cb") || "0";
})();
