/* Languages. The page is written in Spanish; each language has a dictionary
   (i18n/<lang>.js, loaded before this file) from the Spanish text to its own.
   T() translates one string; the content object is translated before the
   page is built, and whatever the scripts write later is translated as it
   appears, so every text, label and tooltip follows the page's language. */
(function () {
  const lang = document.documentElement.lang || "en";
  const dict = (window.I18N && window.I18N[lang]) || {};
  const tr = (s) => {
    if (lang === "es" || typeof s !== "string") return s;
    const k = s.replace(/\s+/g, " ").trim();
    return dict[k] !== undefined ? s.replace(k, dict[k]) : s;
  };
  window.T = tr;

  // The content: every string in it, at any depth.
  const deep = (v) => (typeof v === "string" ? tr(v) : Array.isArray(v) ? v.map(deep) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, deep(x)])) : v);
  if (window.SCAN && lang !== "es") window.SCAN = deep(window.SCAN);
  if (lang === "es") return;

  // The page: text and readable attributes, now and whenever they change.
  const ATTRS = ["alt", "title", "aria-label", "placeholder"];
  const skip = (el) => el && el.closest && el.closest("script, style, code, [translate=no]");
  const doText = (n) => {
    if (skip(n.parentElement)) return;
    const v = n.nodeValue, t = tr(v);
    if (t !== v) n.nodeValue = t;
  };
  const doEl = (el) => {
    for (const a of ATTRS) {
      const v = el.getAttribute && el.getAttribute(a);
      if (v) { const t = tr(v); if (t !== v) el.setAttribute(a, t); }
    }
  };
  const walk = (root) => {
    if (root.nodeType === 3) return doText(root);
    if (root.nodeType !== 1 || skip(root)) return;
    doEl(root);
    root.querySelectorAll("*").forEach(doEl);
    const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let n;
    while ((n = w.nextNode())) doText(n);
  };
  const start = () => {
    walk(document.body);
    new MutationObserver((list) => {
      for (const m of list) {
        if (m.type === "characterData") doText(m.target);
        else if (m.type === "attributes") doEl(m.target);
        else m.addedNodes.forEach(walk);
      }
    }).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  };
  if (document.body) start();
  else document.addEventListener("DOMContentLoaded", start);
})();
