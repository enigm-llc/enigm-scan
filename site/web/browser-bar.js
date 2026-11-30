/* The browser's own bars (the status bar and toolbars on a phone) take the
   colour of what is under them: black over the dark parts, light elsewhere. */
{
  const meta = document.querySelector('meta[name="theme-color"]') || document.head.appendChild(Object.assign(document.createElement("meta"), { name: "theme-color" }));
  const dark = [...document.querySelectorAll(".portada, .dl-hero, .final, .site-footer")];
  const DARK = "#050505", LIGHT = "#f7f7f7";
  let last = "";
  const isDark = (y) => dark.some((el) => { const r = el.getBoundingClientRect(); return r.top <= y && r.bottom > y; });
  const sync = () => {
    const top = isDark(1) ? DARK : LIGHT;
    if (top === last) return;
    last = top;
    meta.content = top;
    // Safari takes the colour from the page's own background as well.
    document.documentElement.style.backgroundColor = top;
  };
  addEventListener("scroll", sync, { passive: true });
  addEventListener("resize", sync);
  sync();
}
