/* Runs first, in the head of every page. */
(function () {
  var root = document.documentElement;
  root.dataset.theme = "light";

  // A first visit to the English pages goes to the browser's language, if
  // the site has it. A language chosen in the footer is remembered and wins.
  if (root.lang === "en") {
    var others = ["es", "fr", "de", "it", "pt"], saved = null;
    try { saved = localStorage.getItem("enigm-scan-lang"); } catch (e) {}
    var go = function (lang) { location.replace("/" + lang + location.pathname + location.search + location.hash); };
    if (saved) {
      if (others.indexOf(saved) >= 0) go(saved);
    } else {
      var wanted = navigator.languages || [navigator.language || ""];
      for (var i = 0; i < wanted.length; i++) {
        var lang = String(wanted[i]).slice(0, 2).toLowerCase();
        if (lang === "en") break;
        if (others.indexOf(lang) >= 0) { go(lang); break; }
      }
    }
  }

  // The headline's entrance waits for its font (at most 1.2 s), so the words
  // don't change shape while they move.
  var ready = function () { root.classList.add("fonts-ready"); };
  setTimeout(ready, 1200);
  if (document.fonts && document.fonts.load) document.fonts.load('700 48px "Roboto"').then(ready, ready);
  else ready();
})();
