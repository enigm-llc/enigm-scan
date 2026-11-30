/* The floating menu changes shape one way only: it glides from its old width
   to its new one while what arrives fades in. The search in the FAQ and the
   button that joins the menu once the page is under way both use it. */
(function () {
  const header = document.querySelector(".site-header");
  const pill = header.querySelector(".pill");
  const btn = pill.querySelector(".btn");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let glide = null;

  // Runs change(), then animates the menu from the width it had to the one
  // it has now. Called again mid-way, it carries on from where it was.
  const morph = (change) => {
    const from = pill.getBoundingClientRect().width;
    if (glide) glide.cancel();
    change();
    const to = pill.getBoundingClientRect().width;
    if (reduce || Math.abs(to - from) < 1) return;
    glide = pill.animate([{ width: from + "px" }, { width: to + "px" }], { duration: 520, easing: "cubic-bezier(.22,1,.36,1)" });
  };

  // The button fades out before the menu narrows, so it never shows cut.
  let shown = false, leaving = 0;
  const offer = (on) => {
    if (on === shown) return;
    shown = on;
    btn.tabIndex = on ? 0 : -1;
    btn.setAttribute("aria-hidden", String(!on));
    clearTimeout(leaving);
    if (on) {
      btn.classList.remove("leaving");
      morph(() => header.classList.add("cta"));
      return;
    }
    btn.classList.add("leaving");
    leaving = setTimeout(() => {
      btn.classList.remove("leaving");
      morph(() => header.classList.remove("cta"));
    }, reduce ? 0 : 180);
  };

  window.Menu = { morph, offer };
})();
