/* ---------- Footer, shared by every page ----------
   Black, carrying on from the Enigm banner: the mark and one line, the
   links by subject, the certifications, then the copyright and the
   language menu. */
{
  // Pages live at /, /download and the same under /es/, /fr/… for each language.
  const here = document.documentElement.lang;
  const home = here === "en" ? "/" : `/${here}/`;
  const onLanding = !/\/download\/?$/.test(location.pathname);
  const sec = (id) => (onLanding ? "#" + id : home + "#" + id);
  const ic = (d, s = 16, w = 1.8) => `<svg width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const OUT = ic('<path d="M7 7h10v10"/><path d="M7 17 17 7"/>', 13, 2);
  const SHIELD = ic('<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>', 18, 1.7);
  const GLOBE = ic('<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>', 16, 1.6);
  const CHEV = ic('<path d="m6 9 6 6 6-6"/>', 14, 2);
  const CHECK = ic('<path d="M20 6 9 17l-5-5"/>', 15, 2.2);
const SOCIAL = [
    ["X", "https://x.com/enigm_io", '<path fill="currentColor" stroke="none" transform="translate(2.5 2.5) scale(0.79)" d="M18.9 2H22l-7.6 8.7L23 22h-7l-5.5-7.2L4.2 22H1l8.1-9.3L1 2h7.1l5 6.6zM17.7 20h1.7L7.2 3.9H5.4z"/>'],
    ["Instagram", "https://www.instagram.com/enigm.io/", "<rect width=\"20\" height=\"20\" x=\"2\" y=\"2\" rx=\"5\" ry=\"5\"/><path d=\"M16 11.37A4 4 0 1 1 12.63 8 4 4 0 0 1 16 11.37z\"/><line x1=\"17.5\" x2=\"17.51\" y1=\"6.5\" y2=\"6.5\"/>"],
    ["LinkedIn", "https://www.linkedin.com/company/enigm-io/", "<path d=\"M16 8a6 6 0 0 1 6 6v7h-4v-7a2 2 0 0 0-2-2 2 2 0 0 0-2 2v7h-4v-7a6 6 0 0 1 6-6z\"/><rect width=\"4\" height=\"12\" x=\"2\" y=\"9\"/><circle cx=\"4\" cy=\"4\" r=\"2\"/>"],
    ["YouTube", "https://www.youtube.com/@Enigm-io", "<path d=\"M2.5 17a24.12 24.12 0 0 1 0-10 2 2 0 0 1 1.4-1.4 49.56 49.56 0 0 1 16.2 0A2 2 0 0 1 21.5 7a24.12 24.12 0 0 1 0 10 2 2 0 0 1-1.4 1.4 49.55 49.55 0 0 1-16.2 0A2 2 0 0 1 2.5 17\"/><path d=\"m10 15 5-3-5-3z\"/>"],
    ["GitHub", "https://github.com/enigm-llc", "<path d=\"M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.403 5.403 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4\"/><path d=\"M9 18c-4.51 2-5-2-7-2\"/>"]
  ];
  const LANGS = [["es", "Español"], ["en", "English"], ["fr", "Français"], ["de", "Deutsch"], ["it", "Italiano"], ["pt", "Português"]];
  const ext = (href, label) => `<a href="${href}" target="_blank" rel="noopener">${label}<span class="out">${OUT}</span></a>`;
  let colN = 0;
  // Each group's title is also a button: on a phone the groups fold, and a
  // tap on the title (with its +) opens one.
  const col = (title, links) => { const id = "f-col-" + colN++; return `<nav class="f-col" aria-label="${title}"><h3><button type="button" aria-expanded="false" aria-controls="${id}">${title}<i aria-hidden="true"></i></button></h3><ul id="${id}">${links.map((l) => `<li>${l}</li>`).join("")}</ul></nav>`; };

  const f = document.querySelector(".site-footer");
  f.innerHTML = `
  <div class="f-in">
    <div class="f-top">
      <div class="f-brand">
        <a class="f-mark" href="${onLanding ? "#descarga" : home}"><img src="/web/assets/enigm-scan-logo-white.svg" alt="Enigm Scan" width="152" height="28"></a>
        <p>Comprueba si tu móvil tiene spyware conocido, desde tu ordenador y sin que tus datos salgan de él.</p>
        <ul class="f-certs" aria-label="Certificaciones de Enigm">
          <li tabindex="0" aria-describedby="tip-iso"><img src="/web/assets/cert-iso27001-white.png" alt="ISO/IEC 27001"><span class="tip" id="tip-iso" role="tooltip">ISO/IEC 27001</span></li>
          <li tabindex="0" aria-describedby="tip-star"><img src="/web/assets/cert-star-white.png" alt="CSA STAR Level 1"><span class="tip" id="tip-star" role="tooltip">CSA STAR Level 1</span></li>
          <li tabindex="0" aria-describedby="tip-ce"><img src="/web/assets/cert-cyber-essentials-white.png" alt="Cyber Essentials"><span class="tip" id="tip-ce" role="tooltip">Cyber Essentials</span></li>
        </ul>
      </div>
      ${col("Producto", [
        `<a href="${sec("como")}">Cómo funciona</a>`,
        `<a href="${sec("buscamos")}">Qué buscamos</a>`,
        `<a href="${sec("revisamos")}">Qué revisamos</a>`,
        `<a href="${sec("faq")}">Preguntas frecuentes</a>`,
      ])}
      ${col("Recursos", [
        `<a href="download">Descargar</a>`,
        ext("https://docs.enigm.io", "Documentación"),
        ext("https://github.com/enigm-llc/enigm-scan", "Código abierto"),
        ext("https://github.com/enigm-llc/enigm-scan/security", "Seguridad"),
      ])}
      ${col("Empresa", [
        ext("https://enigm.io", "Conoce Enigm"),
        ext("https://enigm.io/contact", "Contacto"),
        ext("https://enigm.io/about-us", "Sobre nosotros"),
        ext("https://enigm.io/contact", "Soporte"),
      ])}
    </div>
    <div class="f-bottom">
      <span class="f-copy">© ${new Date().getFullYear()} Enigm, Swiss privacy<i></i><a href="https://enigm.io/legal" target="_blank" rel="noopener">Legal</a></span>
      <ul class="f-social" aria-label="Enigm en redes sociales">${SOCIAL.map(([n, href, d]) => `<li><a href="${href}" target="_blank" rel="noopener" aria-label="${n}" title="${n}">${ic(d, 18, 1.8)}</a></li>`).join("")}</ul>
      <div class="f-lang">
        <button class="f-pref" type="button" aria-haspopup="menu" aria-expanded="false" aria-label="${T("Idioma")}: ${LANGS.find(([k]) => k === document.documentElement.lang)[1]}">${GLOBE}<span>${LANGS.find(([k]) => k === document.documentElement.lang)[1]}</span>${CHEV}</button>
        <div class="f-menu" role="menu" hidden>${LANGS.map(([k, l]) => `<button type="button" role="menuitemradio" data-lang="${k}" aria-checked="${k === document.documentElement.lang}"><span>${l}</span><i>${CHECK}</i></button>`).join("")}</div>
      </div>
    </div>
  </div>`;

  // The language menu: opens upwards, closes on a click elsewhere or Escape.
  const btn = f.querySelector(".f-pref"), menu = f.querySelector(".f-menu");
  const close = () => { menu.hidden = true; btn.setAttribute("aria-expanded", "false"); };
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    const open = menu.hidden;
    menu.hidden = !open; btn.setAttribute("aria-expanded", String(open));
    if (open) menu.querySelector("[aria-checked='true']").focus();
  });
  menu.addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    // Go to the same page in the chosen language, and remember the choice.
    const to = b.dataset.lang;
    try { localStorage.setItem("enigm-scan-lang", to); } catch {}
    if (to === here) { close(); return; }
    const page = onLanding ? "" : "download";
    location.href = (to === "en" ? "/" : `/${to}/`) + page + location.hash;
  });
  menu.addEventListener("keydown", (e) => {
    const list = [...menu.querySelectorAll("button")], i = list.indexOf(document.activeElement);
    if (e.key === "Escape") { close(); btn.focus(); }
    if (e.key === "ArrowDown") { e.preventDefault(); list[(i + 1) % list.length].focus(); }
    if (e.key === "ArrowUp") { e.preventDefault(); list[(i - 1 + list.length) % list.length].focus(); }
  });
  document.addEventListener("click", close);

  // Folding groups on phones; on wider screens they are always open.
  const phone = matchMedia("(max-width: 560px)");
  const EASE = "cubic-bezier(.22,1,.36,1)";
  f.querySelectorAll(".f-col").forEach((c) => {
    const b = c.querySelector("h3 button"), ul = c.querySelector("ul");
    b.addEventListener("click", () => {
      if (!phone.matches) return;
      const open = b.getAttribute("aria-expanded") !== "true";
      b.setAttribute("aria-expanded", String(open));
      c.classList.toggle("open", open);
      if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      ul._a && ul._a.cancel();
      const h = ul.scrollHeight;
      ul._a = ul.animate(open ? [{ height: "0px", opacity: 0 }, { height: h + "px", opacity: 1 }] : [{ height: h + "px", opacity: 1 }, { height: "0px", opacity: 0 }], { duration: open ? 380 : 300, easing: EASE });
      ul._a.onfinish = () => (ul._a = null);
    });
  });
}
