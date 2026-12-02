// Enigm Scan landing: the current download screen, then the app itself in
// 3D telling "Cómo funciona", then what it looks for, checks and keeps private.
const S = window.SCAN;
const fmt = (n) => n.toLocaleString({ es: "es-ES", en: "en-GB", fr: "fr-FR", de: "de-DE", it: "it-IT", pt: "pt-PT" }[document.documentElement.lang] || "en-GB");
const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
const icon = (paths, size = 22, sw = 1.5) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
const I = {
  arrow: icon('<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>', 20, 1.8),
  check: icon('<path d="M20 6 9 17l-5-5"/>', 12, 2.6),
  msg: icon('<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>'),
  web: icon('<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>'),
  app: icon('<rect width="7" height="7" x="3" y="3" rx="1"/><rect width="7" height="7" x="14" y="3" rx="1"/><rect width="7" height="7" x="14" y="14" rx="1"/><rect width="7" height="7" x="3" y="14" rx="1"/>'),
  doc: icon('<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/>'),
  net: icon('<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>'),
  log: icon('<path d="M15 12h-5"/><path d="M15 8h-5"/><path d="M19 17V5a2 2 0 0 0-2-2H4"/><path d="M8 21h12a2 2 0 0 0 2-2v-1a1 1 0 0 0-1-1H11a1 1 0 0 0-1 1v1a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v2a1 1 0 0 0 1 1h3"/>'),
  phone: icon('<rect width="14" height="20" x="5" y="2" rx="2" ry="2"/><path d="M12 18h.01"/>', 30),
  laptop: icon('<path d="M20 16V7a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v9m16 0H4m16 0 1.28 2.55a1 1 0 0 1-.9 1.45H3.62a1 1 0 0 1-.9-1.45L4 16"/>', 30),
  pLaptop: icon('<path d="M2 20h20"/><path d="m9 10 2 2 4-4"/><rect x="3" y="4" width="18" height="12" rx="2"/>', 22, 1.6),
  pUser: icon('<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="17" x2="22" y1="8" y2="13"/><line x1="22" x2="17" y1="8" y2="13"/>', 22, 1.6),
  pPhoto: icon('<line x1="2" x2="22" y1="2" y2="22"/><path d="M10.41 10.41a2 2 0 1 1-2.83-2.83"/><line x1="13.5" x2="6" y1="13.5" y2="21"/><line x1="18" x2="21" y1="12" y2="15"/><path d="M3.59 3.59A1.99 1.99 0 0 0 3 5v14a2 2 0 0 0 2 2h14c.55 0 1.052-.22 1.41-.59"/><path d="M21 15V5a2 2 0 0 0-2-2H9"/>', 22, 1.6),
  pCode: icon('<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>', 22, 1.6),
  cable: icon('<path d="M17 21v-2a1 1 0 0 1-1-1v-1a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v1a1 1 0 0 1-1 1"/><path d="M19 15V6.5a1 1 0 0 0-7 0v11a1 1 0 0 1-7 0V9"/><path d="M21 21v-2h-4"/><path d="M3 5h4V3"/><path d="M7 5a1 1 0 0 1 1 1v1a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a1 1 0 0 1 1-1V3"/>', 26),
  cloud: icon('<path d="m2 2 20 20"/><path d="M5.782 5.782A7 7 0 0 0 9 19h8.5a4.5 4.5 0 0 0 1.307-.193"/><path d="M21.532 16.5A4.5 4.5 0 0 0 17.5 10h-1.79A7.008 7.008 0 0 0 10 5.07"/>', 20),
};
const os = (name) => `<i class="os-icon" style="--src:url(/web/assets/${name}.svg)" aria-hidden="true"></i>`;
const go = (label = "Analizar mi móvil") => `<a class="go" href="download">${label}<span class="disc">${I.arrow}</span></a>`;
const meta = `<div class="meta"><b>${S.hero.note}</b><span>${os("apple")}iPhone</span><span>${os("android")}Android</span></div>`;
// The real app, running with demo data, one screen per step. It renders in
// the visitor's own system (San Francisco and macOS greys on a Mac) and in the
// page's language, so every animation is the app's own.
const LANG = document.documentElement.lang || "en";
const APP = "/demo";
const appSrc = (s) => `${APP}?theme=dark&lang=${LANG}&${s.q}${innerWidth <= 860 ? "&focus=850,358" : ""}`;
const screen = (s, on) => `<div class="f${on ? " on" : ""}" data-kind="${s.img}"><iframe title="${s.alt}" data-src="${appSrc(s)}" tabindex="-1"></iframe></div>`;
const CLIP = { x: 639, y: 154, h: 460 };

// The app's own four steps, each with the real screen and phone animation.
const STEPS = [
  ["Conectar", "Con un cable y la pantalla desbloqueada. En iPhone acepta «Confiar» e introduce tu código; en Android, activa la depuración USB."],
  ["Extraer", "Mensajes, ajustes y apps se copian a una carpeta temporal de tu ordenador. El porcentaje lo da el propio móvil y tus fotos y vídeos se quedan en él."],
  ["Analizar", "Tu ordenador compara cada archivo con 12.461 indicadores firmados y con los módulos forenses de MVT, y busca comportamientos de espionaje."],
  ["Informe", "Un informe claro con lo que se revisó, lo que se encontró y qué hacer. Puedes guardarlo en PDF; al cerrar la app, se borra."],
];
const STATES = [
  { step: 0, img: "search", q: "screen=search", alt: "La app busca el móvil conectado" },
  { step: 1, img: "copy", q: "screen=copy", alt: "La app copia el iPhone al ordenador" },
  { step: 2, img: "analyze", q: "screen=analysis", alt: "La app busca spyware con 12.461 indicadores firmados" },
  { step: 3, img: "report", q: "screen=report", alt: "Informe con indicios encontrados" },
];
const STEP_SUBS = [[], [], [], []];

const families = S.families;
const other = S.total - families.reduce((a, [, c]) => a + c, 0);
const CHECKS = [
  ["msg", "Mensajes"],
  ["web", "Navegación"],
  ["app", "Apps y procesos"],
  ["doc", "Perfiles y sistema"],
  ["net", "Conexiones"],
  ["log", "Registros del iPhone"],
];
// The FAQ, in the order a person needs it: before, during and after.
const GROUP = ["antes", "antes", "antes", "antes", "antes", "durante", "durante", "durante", "durante", "despues", "despues", "despues", "durante", "antes", "despues", "antes", "antes"];

document.getElementById("main").innerHTML = `
<section class="portada" id="descarga">
  <canvas class="hive" aria-hidden="true"></canvas>
  <div class="words">
    <h1>${(() => { let n = 0; const words = (s) => s.split(" ").map((w) => `<span class="w" style="--n:${n++}">${w}</span>`).join(" "); return `${words(S.hero.title)} <span class="tone">${words(S.hero.tone)}</span>`; })()}</h1>
    <div class="go-row">${go()}${meta}</div>
  </div>
  <a class="cue" href="#como" aria-label="Bajar a cómo funciona"><span class="mouse" aria-hidden="true"><i></i></span><span>Cómo funciona</span></a>
</section>

<section class="dlband" id="como">
  <div class="wrap">
    <h2 class="rv">${S.compatTitle}. <span class="tone">Solo necesitas tres cosas</span></h2>
    <ol class="need">
      <li class="rv" style="--i:1"><span class="icons">${os("apple")}${os("windows")}${os("linux")}</span><b>Un ordenador</b><p>Un Mac con macOS 13 o posterior, o un PC con Windows o Linux.</p><small>Para un iPhone en Windows, instala antes Apple Devices de Microsoft Store. En Linux hace falta usbmuxd, que casi todas las distribuciones incluyen.</small></li>
      <li class="rv" style="--i:2"><span class="icons">${os("apple")}${os("android")}</span><b>Tu móvil</b><p>Un iPhone o un móvil Android, con la pantalla desbloqueada.</p><small>En Android activa la depuración USB; la app te explica cómo.</small></li>
      <li class="rv" style="--i:3"><span class="icons">${I.cable}</span><b>Un cable USB</b><p>De datos, no solo de carga.</p><small>Algunos cables baratos solo cargan y el ordenador no ve el móvil con ellos.</small></li>
    </ol>
  </div>
</section>

<section class="story" aria-label="Cómo funciona, paso a paso">
  <div class="stage">
    <ol class="steps">
      ${STEPS.map(([t, p], i) => `<li class="step" data-step="${i}" tabindex="0">
        <span class="k"><span class="tick">${I.check}</span>Paso ${i + 1} de 4</span>
        <h3>${t}</h3>
        <div class="body"><div>
          <p>${p}</p>
          ${STEP_SUBS[i].length ? `<div class="sub">${STEP_SUBS[i].map((s) => `<span>${s}</span>`).join("")}</div>` : ""}
        </div></div>
      </li>`).join("")}
    </ol>
    <div class="scene">
      <div class="win">
        <div class="win-bar"><i></i><i></i><i></i><b>Enigm Scan</b></div>
        <div class="frames">${STATES.map((s, i) => screen(s, i === 0)).join("")}</div>
      </div>
    </div>
  </div>
</section>

<section class="sec" id="buscamos">
  <div class="wrap">
    <div class="head"><h2 class="title rv">${S.familiesTitle}</h2><p class="lede rv" style="--i:1">Rastros que dejan familias de spyware conocidas y las apps de stalkerware que se usan para espiar a una pareja o a un familiar.</p></div>
    <p class="count rv" data-count="${S.total}">0</p>
    <span class="count-label rv">indicadores firmados por Enigm: dominios, archivos, apps, certificados y más.</span>
    <div class="share" role="img" aria-label="Reparto de indicadores por familia">
      ${families.map(([n, c], i) => `<i data-fam="${i}" style="--w:${(c / S.total) * 100}%;--a:${0.9 - i * 0.11}"></i>`).join("")}<i data-fam="6" style="--w:${(other / S.total) * 100}%;--a:.12"></i>
    </div>
    <ul class="fam-list">
      ${families.map(([n, c], i) => `<li data-fam="${i}"><span class="nm"><i class="sw" style="--a:${0.9 - i * 0.11}"></i><b>${n}</b></span><span>${fmt(c)}</span></li>`).join("")}
      <li data-fam="6"><span class="nm"><i class="sw" style="--a:.12"></i><b>Otras familias</b></span><span>${fmt(other)}</span></li>
    </ul>
    <div class="sources rv"><span>Con la investigación de</span><ul>${[
      // Strong and light marks alternate, so no stretch of the row looks heavier.
      ["eset", "ESET", 26], ["amnesty", "Amnistía Internacional", 40], ["mvt", "MVT, de Amnesty Tech", 28], ["volexity", "Volexity", 40],
      ["talos", "Cisco Talos", 34], ["echap", "Echap", 32], ["proofpoint", "Emerging Threats, de Proofpoint", 25], ["enigm", "Detección propia de Enigm", 34],
    ].map(([f, n, h]) => `<li title="${n}"><img src="/web/assets/sources/${f}.png" alt="${n}" style="--h:${h}px"></li>`).join("")}</ul></div>
  </div>
</section>

<section class="sec" id="revisamos">
  <div class="wrap">
    <div class="head"><h2 class="title rv">${S.checkTitle}</h2><p class="lede rv" style="--i:1">Seis lugares donde el spyware deja huella. Cada uno aparece en el informe, con lo que se encontró o con el motivo si no se pudo revisar.</p></div>
    <div class="checklist rv" role="table" aria-label="Comprobaciones de un informe de ejemplo, de un móvil Android">
      <div class="cl-head" role="row"><span role="columnheader">Comprobación</span><span role="columnheader">Qué se analiza</span><span role="columnheader">En el informe</span></div>
      ${S.checks.map((c, i) => {
        const na = i === 5;
        return `<div class="cl-row${na ? " na" : ""}" role="row"><span class="cl-place" role="cell"><span class="ico">${I[CHECKS[i][0]]}</span>${CHECKS[i][1]}</span><span class="cl-what" role="cell">${c}</span><span role="cell"><span class="cl-state"><span class="ok">${na ? icon('<path d="M7 12h10"/>', 12, 2.6) : I.check}</span>${na ? "No aplica en Android" : "Revisado"}</span></span></div>`;
      }).join("")}
      <div class="cl-foot"><span>Ejemplo de un informe de <b>Android</b>: 5 de 6 comprobaciones revisadas.</span><span>Si algo no se puede revisar, el informe dice por qué.</span></div>
    </div>

    <div class="finding-block">
      <p class="fb-lead rv"><span>Así se ve un indicio.</span> Si una comprobación encuentra algo, el informe lo explica así. Un indicio no confirma una infección: te dice qué hacer sin borrar las pruebas.</p>
      <div class="anatomy rv" style="--i:2">
        <ul class="guides" aria-label="Partes de un indicio">
          <li style="--y:0.14"><b>Qué es y cuánto preocupa</b><span>Gravedad, confianza y lo encontrado</span></li>
          <li style="--y:0.38"><b>Qué hacer</b><span>El siguiente paso, sin borrar pruebas</span></li>
          <li style="--y:0.7"><b>La prueba y su fuente</b><span>Evidencia, fecha e investigación pública</span></li>
        </ul>
        <div class="sample">
          <div class="sample-bar"><span>Informe · Indicios</span><span class="sample-n">1 de 3</span></div>
          <div class="sample-card"><iframe title="Un indicio real del informe de la app, con datos de ejemplo" data-src="${APP}?theme=dark&lang=${LANG}&screen=finding" tabindex="-1" loading="lazy"></iframe></div>
        </div>
      </div>
    <ul class="kinds">
      <li class="rv"><b>Indicio</b><span>Coincide con spyware conocido: una app, un archivo o un dominio publicados por investigadores.</span></li>
      <li class="rv" style="--i:1"><b>Punto a revisar</b><span>Algo poco habitual que no coincide con nada conocido y que también aparece en móviles sanos.</span></li>
      <li class="rv" style="--i:2"><b>Comprobaciones</b><span>Lo que se revisó y lo que no, siempre con el motivo.</span></li>
    </ul>
    </div>
  </div>
</section>

<section class="vault" id="privacidad">
  <div class="wrap">
    <div class="vault-grid">
      <div class="vault-words">
        <h2 class="rv">Tus datos no salen de tu ordenador. <span class="tone">¡Nunca!</span></h2>
        <p class="rv" style="--i:1">La copia del móvil, el análisis y el informe ocurren dentro de tu ordenador. Internet solo trae dos cosas: las listas de indicadores, firmadas, y el número de la última versión.</p>
      </div>
      <div class="vault-art" aria-hidden="true">
        <div class="lap vlap"><div class="lap-lid"><div class="lap-screen"></div></div><div class="lap-base"></div></div>
        <canvas class="vscene"></canvas>
      </div>
    </div>
    <ul class="pros">
      ${[
        ["Ningún servidor ve tus datos", "No hay nube que reciba la copia: no se puede filtrar lo que nunca sale."],
        ["Sin cuenta ni rastro", "Ni registro, ni correo, ni tarjeta. Nadie sabe que lo has usado."],
        ["Se borra al cerrar", "La copia del móvil y el informe desaparecen. Tus fotos ni se copian."],
        ["Abierto y verificable", "Código público e indicadores firmados: compruébalo tú."],
      ].map(([b, p], i) => `<li class="rv" style="--i:${i + 2}"><span class="ok">${I.check}</span><span><b>${b}</b>${p}</span></li>`).join("")}
    </ul>
  </div>
</section>


<section class="sec" id="faq">
  <div class="wrap">
    <div class="head"><h2 class="title rv">${S.faqTitle}</h2><p class="lede rv" style="--i:1">${S.faqSub}</p></div>
    <div class="faq">${S.faq.map(([q, a], i) => `<details data-g="${GROUP[i]}"><summary><span>${q}</span><i aria-hidden="true"></i></summary><p>${a}</p></details>`).join("")}<div class="none" role="status" hidden><h3><span>Sin resultados para</span> <b translate="no"></b></h3><p>Prueba con otra palabra o mira todas las preguntas.</p><button type="button">Ver todas las preguntas</button></div></div>
  </div>
</section>

<section class="final" aria-label="Enigm">
  <canvas class="earth" aria-hidden="true"></canvas>
  <div class="final-in">
    <h2>Lo que hablas, que se quede entre vosotros. <span class="tone">Enigm cifra tus mensajes y llamadas, y no te pide correo ni teléfono</span></h2>
    <a class="go" href="https://enigm.io" target="_blank" rel="noopener">Descubre Enigm<span class="disc">${I.arrow}</span></a>
  </div>
</section>`;

/* ---------- The hive ----------
   On the portada the hive hunts: a light hops from cell to cell, checking,
   until it reaches a hidden family; the cell turns red, its name appears and
   a wave runs through the hive. On phones the hive stays quiet behind the
   words, whatever the height of the browser. The red glow stays while the pointer is
   over it. The pointer works as a magnifier over the cells and leaves a warm
   trail; a click or a tap sends a wave of its own. */
function hive(canvas, { lit = true, at = [0.8, 0.62], size = 112, dark = false, strength = 1 } = {}) {
  const ctx = canvas.getContext("2d");
  const names = families.map(([n]) => n);
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const TAU = Math.PI * 2, HOLD = 3000, HOP = 95;
  const ink = dark ? "255,255,255" : "0,0,0";
  const RED = dark ? "255,92,97" : "227,91,98";
  const backOut = (v) => 1 + 2.70158 * Math.pow(v - 1, 3) + 1.70158 * Math.pow(v - 1, 2);
  let w, h, d, R, cells = [], origin, mobile = false, phone = false, visible = true, text = { l: 0, r: 0, t: 0, b: 0 };
  let intro = false;
  let found = null, fading = [], hunt = null, nameI = 1;
  const pings = [];
  const start = performance.now();

  const sect = canvas.parentElement;
  const local = (e) => { const r = canvas.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
  sect.addEventListener("pointerdown", (e) => {
    if (reduce || e.target.closest("a, button")) return;
    const [x, y] = local(e);
    pings.push({ x, y, at: performance.now(), k: 0.75 });
  });

  // Where a family may be found: fully on screen, below the menu, above the
  // scroll cue, and never over the words or the button, at any size.
  function pick(prev) {
    const edge = R * 0.95;
    const free = (c) => !(c.x + R * 0.95 > text.l && c.x - R * 0.95 < text.r && c.y + R > text.t && c.y - R < text.b);
    const ok = cells.filter((c) => c !== prev && c.x > edge && c.x < w - edge && c.y - R > 64 && c.y + R < h - 70 && free(c));
    const near = ok.filter((c) => !prev || Math.hypot(c.x - prev.x, c.y - prev.y) < R * 5);
    const away = (near.length ? near : ok).filter((c) => !prev || Math.hypot(c.x - prev.x, c.y - prev.y) > R * 2.4);
    const from = away.length ? away : near.length ? near : ok;
    return from.length ? from[Math.floor(Math.random() * from.length)] : null;
  }
  // The way the light hops: from neighbour to neighbour, roughly towards the
  // target, with a little wandering so it looks like a search.
  function path(from, to) {
    const out = [from];
    let c = from, guard = 0;
    while (c !== to && guard++ < 40) {
      const opts = c.nb.filter((n) => !out.includes(n));
      if (!opts.length) break;
      opts.sort((a, b) => Math.hypot(a.x - to.x, a.y - to.y) - Math.hypot(b.x - to.x, b.y - to.y));
      c = opts.length > 1 && Math.random() < 0.28 && out.length < 6 ? opts[1] : opts[0];
      out.push(c);
    }
    return out;
  }

  function layout() {
    d = devicePixelRatio || 1;
    w = canvas.clientWidth; h = canvas.clientHeight;
    canvas.width = w * d; canvas.height = h * d;
    // Up to a small laptop the headline spans the width: finds go above it.
    mobile = w < 1100;
    phone = w <= 860;
    {
      // The words and the button, with a margin, in canvas coordinates.
      const cr = canvas.getBoundingClientRect(), parts = [...canvas.parentElement.querySelectorAll("h1, .go-row > *")].map((el) => { const r = document.createRange(); r.selectNodeContents(el); return r.getBoundingClientRect(); });
      text = parts.length ? { l: Math.min(...parts.map((r) => r.left)) - cr.left - 16, r: Math.max(...parts.map((r) => r.right)) - cr.left + 24, t: Math.min(...parts.map((r) => r.top)) - cr.top - 10, b: Math.max(...parts.map((r) => r.bottom)) - cr.top + 16 } : { l: 0, r: 0, t: 0, b: 0 };
    }
    R = w < 760 ? size * 0.62 : size * 0.85;
    const dx = Math.sqrt(3) * R, dy = 1.5 * R;
    const spot = mobile ? [0.72, 0.24] : at;
    cells = [];
    for (let row = -1; row * dy < h + R; row++)
      for (let col = -1; col * dx < w + dx; col++) cells.push({ x: col * dx + (row % 2 ? dx / 2 : 0), y: row * dy, heat: 0, glow: 0, ox: 0, oy: 0 });
    const tx = w * spot[0], ty = h * spot[1];
    cells.sort((a, b) => Math.hypot(a.x - tx, a.y - ty) - Math.hypot(b.x - tx, b.y - ty));
    origin = cells[0];
    const far = Math.max(w, h);
    for (const c of cells) {
      c.dist = Math.hypot(c.x - origin.x, c.y - origin.y);
      c.fade = lit ? clamp(1.25 - c.dist / (far * 0.9)) : clamp(1.15 - c.dist / (far * 0.62));
      c.nb = cells.filter((n) => n !== c && Math.hypot(n.x - c.x, n.y - c.y) < dx * 1.05);
    }
    fading = []; found = null; hunt = null;
    if (lit && reduce && !phone) { const c = pick(null) || origin; found = { cell: c, at: -1e7, name: names[0] }; }
  }
  const hex = (x, y, r) => { ctx.beginPath(); for (let i = 0; i < 6; i++) { const a = Math.PI / 6 + (i * Math.PI) / 3; ctx.lineTo(x + r * Math.cos(a), y + r * Math.sin(a)); } ctx.closePath(); };

  function drawFound(f, now, out) {
    const c = f.cell, x = c.x + c.ox, y = c.y + c.oy, age = now - f.at, a = 1 - out;
    const inK = clamp(age / 560);
    const warm = 1;
    const g = ctx.createRadialGradient(x, y, 0, x, y, R * 3.3);
    g.addColorStop(0, dark ? `rgba(200,16,46,${0.4 * inK * a * warm})` : `rgba(240,120,128,${0.28 * inK * a * warm})`);
    g.addColorStop(1, "rgba(200,16,46,0)");
    ctx.fillStyle = g; ctx.fillRect(x - R * 4, y - R * 4, R * 8, R * 8);
    for (let j = 0; j < 2; j++) {
      const pk = clamp((age - j * 240) / 1200);
      if (pk > 0 && pk < 1) { hex(x, y, (R - 2) * (1 + pk * 0.85)); ctx.strokeStyle = `rgba(${RED},${(1 - pk) * 0.6 * a})`; ctx.lineWidth = 1.2; ctx.stroke(); }
    }
    hex(x, y, (R - 2) * (0.7 + 0.3 * backOut(inK)));
    ctx.fillStyle = dark ? `rgba(150,24,32,${0.88 * inK * a})` : `rgba(248,196,200,${0.9 * inK * a})`; ctx.fill();
    ctx.strokeStyle = `rgba(${RED},${inK * a})`; ctx.lineWidth = 1.5; ctx.stroke();
    const fl = 1 - clamp(age / 420);
    if (fl > 0) { hex(x, y, R - 2); ctx.fillStyle = `rgba(255,255,255,${0.35 * fl * fl * a})`; ctx.fill(); }
    const tk = clamp((age - 280) / 460) * a, rise = (1 - tk) * 8;
    ctx.textAlign = "center";
    ctx.fillStyle = dark ? `rgba(255,255,255,${tk})` : `rgba(120,10,24,${tk})`;
    ctx.font = `600 ${R < 100 ? 17 : 21}px Roboto, sans-serif`;
    ctx.fillText(f.name, x, y + 4 + rise);
    ctx.font = "500 11px Roboto, sans-serif";
    ctx.fillStyle = dark ? `rgba(255,190,190,${0.85 * tk})` : `rgba(160,40,52,${0.85 * tk})`;
    ctx.fillText(T("spyware conocido"), x, y + 24 + rise);
  }

  function frame(now) {
    requestAnimationFrame(frame);
    if (!visible || !cells.length) return;
    const t = reduce ? 1e7 : now - start;
    ctx.setTransform(d, 0, 0, d, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const far = Math.max(w, h);


    if (lit && !reduce) {
      // Opening: a wave from the centre, then the first hunt.
      if (!intro && t > 1150) { intro = true; pings.push({ x: origin.x, y: origin.y, at: now, k: 0.9 }); }
      const since = found ? now - found.at : t - 1500;
      if (!hunt && !phone && t > 1500 && since > (found ? HOLD : 0)) {
        const from = found ? found.cell : origin, to = pick(found && found.cell);
        if (to) hunt = { steps: path(from, to), at: now };
      }
      if (hunt) {
        const n = Math.floor((now - hunt.at) / HOP);
        for (let i = 0; i <= Math.min(n, hunt.steps.length - 1); i++) hunt.steps[i].glow = Math.max(hunt.steps[i].glow, i === Math.min(n, hunt.steps.length - 1) ? 0.55 * hunt.steps[i].fade : 0);
        if (n >= hunt.steps.length) {
          const cell = hunt.steps[hunt.steps.length - 1];
          if (found) fading.push({ ...found, out: now });
          found = { cell, at: now, name: names[nameI++ % names.length] };
          pings.push({ x: cell.x, y: cell.y, at: now, k: 0.7 });
          hunt = null;
        }
      }
    }
    for (let i = pings.length - 1; i >= 0; i--) if ((now - pings[i].at) * 0.95 > far * 1.3) pings.splice(i, 1);

    const isFound = (c) => (found && found.cell === c) || fading.some((f) => f.cell === c);
    for (const c of cells) {
      const shown = clamp((t - c.dist * 0.75) / 650);
      if (!shown) continue;
      let ox = 0, oy = 0, k = 0.92 + 0.08 * shown;

      for (const p of pings) {
        const r = (now - p.at) * 0.95, dd = Math.hypot(c.x - p.x, c.y - p.y) || 1;
        const band = clamp(1 - Math.abs(dd - r) / (R * 1.1)) * clamp(1 - r / (far * 1.3));
        if (band > 0 && dd > 1) { c.glow = Math.max(c.glow, band * p.k * c.fade); ox += ((c.x - p.x) / dd) * band * 6; oy += ((c.y - p.y) / dd) * band * 6; }
      }
      c.ox = ox; c.oy = oy;
      const x = c.x + ox, y = c.y + oy;
      hex(x, y, (R - 2) * k);
      ctx.strokeStyle = `rgba(${ink},${(dark ? 0.085 : 0.07) * strength * shown * c.fade})`;
      ctx.lineWidth = 1; ctx.stroke();
      const g = isFound(c) ? 0 : c.glow;
      if (g > 0.015) {
        ctx.fillStyle = `rgba(${ink},${(dark ? 0.04 : 0.03) * g})`; ctx.fill();
        ctx.strokeStyle = `rgba(${ink},${(dark ? 0.32 : 0.24) * g})`; ctx.lineWidth = 1.2; ctx.stroke();
        // A point of data at the heart of each checked cell.
        if (lit && c.glow > 0.2) { ctx.fillStyle = `rgba(${ink},${0.4 * c.glow})`; ctx.beginPath(); ctx.arc(x, y, 1.8, 0, TAU); ctx.fill(); }
      }
      c.glow *= 0.94;
    }
    if (!lit) return;
    fading = fading.filter((f) => now - f.out < 700);
    fading.forEach((f) => drawFound(f, now, clamp((now - f.out) / 700)));
    if (found) drawFound(found, now, 0);
  }
  new IntersectionObserver((e) => { visible = e[0].isIntersecting; }).observe(canvas);
  addEventListener("resize", layout);
  layout();
  // Again once the fonts and the entrance have settled.
  document.fonts && document.fonts.ready.then(() => setTimeout(layout, 1300));
  requestAnimationFrame(frame);
}
hive(document.querySelector(".portada canvas"), { dark: true });


/* ---------- Header: solid once the portada is behind ---------- */
const header = document.querySelector(".site-header");
const portada = document.querySelector(".portada");
const cue = document.querySelector(".cue");
const band = document.querySelector(".dlband");

/* ---------- The story: scroll plays the app ---------- */
const story = document.querySelector(".story");
const finalBanner = document.querySelector(".final");
const frames = [...story.querySelectorAll(".frames .f")];
const steps = [...story.querySelectorAll(".step")];
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
let state = -1;
function progress() {
  const b = story.getBoundingClientRect();
  return clamp(-b.top / Math.max(1, b.height - innerHeight));
}
const iframes = [...story.querySelectorAll(".frames iframe")];
// All four screens load as the section approaches, so none is still blank
// when its turn comes; a screen only takes over once it has drawn itself.
const ready = new Set();
let shown = 0, wanted = 0;
iframes.forEach((f, i) => f.addEventListener("load", () => setTimeout(() => { ready.add(i); if (wanted === i) show(i); }, 450)));
function wake() {
  iframes.forEach((f) => { if (!f.getAttribute("src")) f.src = f.dataset.src; });
}
// The app screens are heavy: they load after the portada's entrance has
// played (or as soon as the visitor scrolls), never during it.
{
  let woke = false;
  const go = () => { if (woke) return; woke = true; wake(); };
  addEventListener("scroll", go, { once: true, passive: true });
  setTimeout(() => (window.requestIdleCallback || setTimeout)(go, { timeout: 1500 }), 2200);
}
function show(i) {
  if (i === shown) return;
  const old = frames[shown];
  old.classList.remove("on");
  old.classList.add("prev");
  frames[i].classList.remove("prev");
  frames[i].classList.add("on");
  clearTimeout(old._t);
  old._t = setTimeout(() => old.classList.remove("prev"), reduce ? 0 : 650);
  shown = i;
}
const fit = () => {
  const box = story.querySelector(".frames");
  box.style.setProperty("--k", (box.clientWidth / (innerWidth <= 860 ? 500 : 1120)).toFixed(4));
};
new ResizeObserver(fit).observe(story.querySelector(".frames"));
fit();
function setState(i) {
  if (i === state) return;
  state = i;
  wanted = i;
  if (ready.has(i)) show(i);
  const s = STATES[i];
  steps.forEach((el, j) => {
    el.classList.toggle("on", j === s.step);
    el.classList.toggle("done", j < s.step);
    const subs = [...el.querySelectorAll(".sub span")];
    const mine = STATES.map((t, k) => [t, k]).filter(([t]) => t.step === j).map(([, k]) => k);
    subs.forEach((sp, k) => sp.classList.toggle("on", mine[k] === i));
  });
}
function tick() {
  const y = scrollY;
  const past = y > portada.offsetHeight - 80;
  // Over the black Enigm banner and the black footer the menu turns dark again.
  const fb = finalBanner.getBoundingClientRect();
  header.classList.toggle("solid", past && !(fb.top < 44));
  // The menu's button joins once the compatibility band is behind the menu,
  // apart from the change of colour.
  Menu.offer(band.getBoundingClientRect().bottom < 80);
  cue.classList.toggle("gone", scrollY > 40);
  const p = progress();
  const i = Math.min(STATES.length - 1, Math.floor(p * STATES.length));
  setState(i);
  // Each step's line fills while its screens play.
  steps.forEach((el, j) => {
    const mine = STATES.map((t, k) => (t.step === j ? k : -1)).filter((k) => k >= 0);
    const a = mine[0] / STATES.length, b = (mine[mine.length - 1] + 1) / STATES.length;
    el.style.setProperty("--fill", clamp((p - a) / (b - a)).toFixed(3));
  });
  requestAnimationFrame(tick);
}
requestAnimationFrame(tick);
// A step can be chosen: the page scrolls to its first screen.
steps.forEach((el, j) => {
  const goTo = () => {
    const first = STATES.findIndex((s) => s.step === j);
    const top = story.offsetTop + (story.offsetHeight - innerHeight) * ((first + 0.2) / STATES.length);
    scrollTo({ top, behavior: reduce ? "auto" : "smooth" });
  };
  el.addEventListener("click", goTo);
  el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); goTo(); } });
});

/* ---------- Menu: one highlight glides between the links ---------- */
{
  const links = [...document.querySelectorAll(".pill .nl")];
  const hl = document.querySelector(".pill .hl");
  const box = hl.parentElement;
  let current = null;
  const place = (a) => {
    if (!a || !a.offsetParent) { hl.classList.remove("on"); return; }
    hl.style.setProperty("--x", a.offsetLeft + "px");
    hl.style.setProperty("--w", a.offsetWidth + "px");
    hl.classList.add("on");
  };
  links.forEach((a) => {
    a.addEventListener("pointerenter", () => place(a));
    a.addEventListener("focus", () => place(a));
  });
  box.addEventListener("pointerleave", () => place(current));
  // The section you are reading keeps its link lit.
  const spied = links.map((a) => { const h = a.getAttribute("href"); return [a, /^#./.test(h) ? document.querySelector(h) : null]; }).filter(([, el]) => el);
  const spy = () => {
    const mid = innerHeight * 0.4;
    let on = null;
    for (const [a, el] of spied) {
      // "Cómo funciona" covers its banner and the four steps after it.
      const end = el.id === "como" ? story : el;
      if (el.getBoundingClientRect().top <= mid && end.getBoundingClientRect().bottom > mid) on = a;
    }
    if (on === current) return;
    current = on;
    links.forEach((a) => a.classList.toggle("on", a === on));
    if (!box.matches(":hover")) place(on);
  };
  addEventListener("scroll", spy, { passive: true });
  addEventListener("resize", () => place(current));
  spy();
}

/* ---------- In-page links glide to their section ---------- */
{
  let anim = 0;
  const glide = (top) => {
    cancelAnimationFrame(anim);
    const from = scrollY, dist = top - from;
    if (reduce || Math.abs(dist) < 2) { scrollTo(0, top); return; }
    const dur = Math.min(1500, 650 + Math.sqrt(Math.abs(dist)) * 9), t0 = performance.now();
    const ease = (v) => (v < 0.5 ? 4 * v * v * v : 1 - Math.pow(-2 * v + 2, 3) / 2);
    const step = (now) => {
      const v = Math.min(1, (now - t0) / dur);
      scrollTo(0, from + dist * ease(v));
      if (v < 1) anim = requestAnimationFrame(step);
    };
    anim = requestAnimationFrame(step);
  };
  // A wheel or a touch takes the scroll back at once.
  ["wheel", "touchstart", "keydown"].forEach((ev) => addEventListener(ev, () => cancelAnimationFrame(anim), { passive: true }));
  document.addEventListener("click", (e) => {
    const a = e.target.closest('a[href^="#"]');
    if (!a) return;
    const id = a.getAttribute("href").slice(1);
    const el = id ? document.getElementById(id) : null;
    if (id && !el) return;
    e.preventDefault();
    glide(el ? el.getBoundingClientRect().top + scrollY : 0);
    if (id) history.replaceState(null, "", "#" + id);
  });
}

/* ---------- The sample finding: the app's own card, loaded when near ---------- */
{
  const box = document.querySelector(".sample-card"), frame = box.querySelector("iframe");
  // On a phone the app lays the card out narrow, as it does itself.
  const fitSample = () => {
    const narrow = box.clientWidth < 600, IW = narrow ? 420 : 1008, IH = narrow ? 495 : 296;
    frame.style.width = IW + "px"; frame.style.height = IH + "px";
    box.style.aspectRatio = narrow ? `${IW} / ${IH - 4}` : "";
    box.style.setProperty("--k", (box.clientWidth / IW).toFixed(4));
    document.querySelector(".anatomy").style.setProperty("--card-h", box.clientHeight + "px");
  };
  new ResizeObserver(fitSample).observe(box);
  fitSample();
  // Loaded while the page is idle after the entrance, so its start-up cost
  // never lands in the middle of a scroll; earlier if the visitor gets close.
  const load = () => { if (!frame.getAttribute("src")) frame.src = frame.dataset.src; };
  setTimeout(() => (window.requestIdleCallback || setTimeout)(load, { timeout: 1500 }), 3200);
  new IntersectionObserver((e, o) => { if (e[0].isIntersecting) { load(); o.disconnect(); } }, { rootMargin: "1200px" }).observe(box);
}

/* ---------- Privacy: a MacBook; the data comes in, is checked, cannot leave, is erased ---------- */
{
  const c = document.querySelector(".vscene"), x = c.getContext("2d");
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const VW = 640, VH = 400, LOOP = 14000;
  let d = 1, s = 1, ox = 0, oy = 0, visible = false, t0 = 0, started = false, edge = VW;
  // The canvas runs past the laptop to the right edge of the window, so the
  // cable can come in from there; the laptop keeps the size of its column.
  // The laptop is the download page's own, drawn in HTML; the canvas lies
  // over it, its units fitted to that laptop's screen, and runs on to the
  // window's right edge for the cable.
  let portX = 600, portY = 350;
  function size() {
    d = devicePixelRatio || 1;
    const box = c.parentElement, W = box.clientWidth;
    const extra = Math.max(0, document.documentElement.clientWidth - box.getBoundingClientRect().right);
    c.style.width = W + extra + "px";
    const H = c.clientHeight;
    c.width = (W + extra) * d; c.height = H * d;
    const cr = c.getBoundingClientRect(), sr = box.querySelector(".lap-screen").getBoundingClientRect(), br = box.querySelector(".lap-base").getBoundingClientRect();
    s = sr.width / D.w; ox = sr.left - cr.left - D.x * s; oy = sr.top - cr.top - D.y * s;
    edge = (W + extra - ox) / s;
    portX = (br.right - 1.5 - cr.left - ox) / s; portY = (br.top + br.height * 0.42 - cr.top - oy) / s;
  }
  // The loop starts from the beginning when the drawing comes into view.
  // It starts once the banner's title is well in view: the cable plugs in a
  // single time, then only what happens on the screen repeats.
  new IntersectionObserver((e) => { visible = e[0].isIntersecting; }).observe(c);
  const vault = c.closest(".vault");
  new IntersectionObserver((e, o) => {
    if (e[0].isIntersecting) { started = true; t0 = performance.now(); o.disconnect(); }
  }, { rootMargin: "0px 0px -35% 0px" }).observe(vault.querySelector("h2"));
  const span = (k, a, b) => Math.min(1, Math.max(0, (k - a) / (b - a)));
  const ease = (v) => 1 - Math.pow(1 - v, 3);
  const inout = (v) => v * v * (3 - 2 * v);
  const rr = (X, Y, w, h, r) => { x.beginPath(); x.roundRect(X, Y, w, h, r); };
  // The display, and a hive laid out symmetrically inside it.
  const D = { x: 91.6, y: 37.6, w: 456.8, h: 285.5 };
  const HR = 19, HW = Math.sqrt(3) * HR, GAP = 4, PX = HW + GAP, PY = 1.5 * HR + GAP * 0.87;
  const COLS = Math.ceil(D.w / PX) + 2, ROWS = Math.ceil(D.h / PY) + 2;
  const gx = D.x + D.w / 2 - ((COLS - 1) * PX) / 2, gy = D.y + D.h / 2 - ((ROWS - 1) * PY) / 2;
  const cells = [];
  for (let r = 0; r < ROWS; r++) {
    const off = r % 2 ? PX / 2 : 0;
    for (let i = 0; i < COLS; i++) cells.push({ x: gx + off + i * PX - PX / 4, y: gy + r * PY, r });
  }
  let seed = 11; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  // Only some cells hold data, and none right on the edges.
  cells.forEach((cl) => { cl.delay = rnd(); cl.ph = rnd() * 6.283; cl.data = rnd() < 0.5 && cl.x - HR > D.x + 4 && cl.x + HR < D.x + D.w - 4 && cl.y - HR > D.y + 4 && cl.y + HR < D.y + D.h - 16; });
  const CELLS_C = cells.reduce((b, c) => (Math.hypot(c.x - D.x - D.w / 2, c.y - D.y - D.h / 2) < Math.hypot(b.x - D.x - D.w / 2, b.y - D.y - D.h / 2) ? c : b));
  const hex = (X, Y, R) => { x.beginPath(); for (let i = 0; i < 6; i++) { const a = Math.PI / 6 + i * Math.PI / 3; x.lineTo(X + R * Math.cos(a), Y + R * Math.sin(a)); } x.closePath(); };
  const G = (a) => `rgba(58,216,132,${a})`, W = (a) => `rgba(255,255,255,${a})`;
  size(); addEventListener("resize", size);
  new ResizeObserver(size).observe(c.parentElement);
  function laptop(k, now, first) {
    // The cable: it comes in from the edge of the window, lies on the table and
    // rises into the port on the right, carrying the data as the app draws it.
    // The port is on the base's right edge: the cable is drawn in the old
    // place and moved there.
    const TX = portX - 612.5, TY = portY - 348.2;
    x.save(); x.translate(TX, TY);
    const R = edge + 4 - TX;
    // Plugged in at the start of each loop, pulled out at its end.
    const plugIn = first ? ease(span(k, 0.0, 0.06)) : 1;
    const shift = 84 * (1 - plugIn);
    x.save(); x.translate(shift, 0);
    const cable = () => { x.beginPath(); x.moveTo(R, 348); x.lineTo(632, 348); };
    x.lineCap = "round"; x.lineJoin = "round";
    // Its shadow on the table.

    // Body: a dark jacket, a darker underside and a soft highlight on top.
    cable(); x.strokeStyle = "#060607"; x.lineWidth = 6; x.stroke();
    cable(); x.strokeStyle = "#1b1b1e"; x.lineWidth = 4.2; x.stroke();
    x.save(); x.translate(0, -1.1); cable(); x.strokeStyle = "rgba(255,255,255,.16)"; x.lineWidth = 1.1; x.stroke(); x.restore();
    // A fine braid.
    x.save(); x.translate(0, 0.4); cable(); x.setLineDash([1.2, 2.4]); x.strokeStyle = "rgba(255,255,255,.06)"; x.lineWidth = 3.2; x.stroke(); x.restore();
    // Strain relief, tapering into the plug.
    x.beginPath(); x.moveTo(640, 344.6); x.lineTo(630, 345); x.lineTo(630, 351); x.lineTo(640, 351.4); x.quadraticCurveTo(643, 348, 640, 344.6); x.closePath();
    const relief = x.createLinearGradient(0, 344.6, 0, 351.4); relief.addColorStop(0, "#2c2c30"); relief.addColorStop(0.5, "#18181b"); relief.addColorStop(1, "#0b0b0c");
    x.fillStyle = relief; x.fill();
    // The aluminium plug, with a bevel and a line of light.
    rr(614.5, 344.6, 16, 6.8, 2.2);
    const plug = x.createLinearGradient(0, 344.6, 0, 351.4); plug.addColorStop(0, "#ececf0"); plug.addColorStop(0.35, "#c4c4ca"); plug.addColorStop(0.7, "#8e8e95"); plug.addColorStop(1, "#5f5f66");
    x.fillStyle = plug; x.fill();
    x.fillStyle = "rgba(255,255,255,.7)"; x.fillRect(616.5, 345.3, 12, 0.6);
    x.fillStyle = "rgba(0,0,0,.18)"; x.fillRect(616.5, 350.4, 12, 0.6);
    rr(612.5, 345.6, 3, 4.8, 1); x.fillStyle = "#050506"; x.fill();
    x.restore();
    // A short flash at the port as the plug clicks in.
    const click = first ? span(k, 0.055, 0.075) * (1 - span(k, 0.075, 0.11)) : 0;
    if (click) {
      const g = x.createRadialGradient(612, 348, 0, 612, 348, 16); g.addColorStop(0, G(0.55 * click)); g.addColorStop(1, G(0));
      x.fillStyle = g; x.fillRect(594, 330, 36, 36);
    }
    if (k > 0.07 && k < 0.3 && !still) {
      const path = [[R, 348], [614, 348]];
      const seg = path.slice(1).map((p, i) => Math.hypot(p[0] - path[i][0], p[1] - path[i][1]));
      const total = seg.reduce((a, b) => a + b, 0);
      const at = (u) => { let dd = u * total; for (let i = 0; i < seg.length; i++) { if (dd <= seg[i]) { const r = dd / seg[i]; return [path[i][0] + (path[i + 1][0] - path[i][0]) * r, path[i][1] + (path[i + 1][1] - path[i][1]) * r]; } dd -= seg[i]; } return path[path.length - 1]; };
      const end = span(k, 0.27, 0.3);
      const n = Math.max(6, Math.round(total / 18)), speed = total / 120;
      for (let i = 0; i < n; i++) {
        const u = ((now / 1000 / speed) + i / n) % 1;
        const [bx, by] = at(u);
        const a = (1 - end) * (u > 0.95 ? (1 - u) / 0.05 : 1);
        const sz = 2.6 + (i % 3) * 0.6;
        x.fillStyle = G(0.9 * a); rr(bx - sz / 2, by - sz / 2, sz, sz, 0.8); x.fill();
      }
      const p = 0.5 + 0.5 * Math.sin(now / 260);
      const g = x.createRadialGradient(610, 348, 0, 610, 348, 12); g.addColorStop(0, G(0.3 * p * (1 - end))); g.addColorStop(1, G(0));
      x.fillStyle = g; x.fillRect(598, 336, 24, 24);
    }
      x.restore();
  }
  // Inside the laptop. The empty hive always shows, so the screen is never
  // blank; data arrives, is checked, cannot leave, and at the end flies into
  // a bin that closes and empties, then the next round begins.
  const BIN = { x: D.x + D.w / 2, y: D.y + D.h - 40 };
  // The bin is the usual trash icon, drawn large; its lid lifts on the left.
  const LID = new Path2D("M3 6h18M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2");
  const BODY = new Path2D("M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6M10 11v6M14 11v6");
  function bin(a, lid, squash, fill) {
    if (a <= 0) return;
    x.save();
    x.translate(BIN.x, BIN.y);
    const g = x.createRadialGradient(0, 0, 4, 0, 0, 34);
    g.addColorStop(0, `rgba(14,14,16,${0.95 * a})`); g.addColorStop(0.7, `rgba(14,14,16,${0.85 * a})`); g.addColorStop(1, "rgba(14,14,16,0)");
    x.fillStyle = g; x.beginPath(); x.arc(0, 0, 34, 0, 7); x.fill();
    x.scale((1 + 0.08 * squash) * (0.85 + 0.15 * a), (1 - 0.1 * squash) * (0.85 + 0.15 * a));
    x.translate(-14.4, -14.4); x.scale(1.2, 1.2);
    x.strokeStyle = W(0.85 * a); x.lineWidth = 1.5; x.lineCap = "round"; x.lineJoin = "round";
    // What it holds shows as a soft fill rising inside.
    if (fill > 0) { x.save(); x.beginPath(); x.rect(5, 22 - 15 * fill, 14, 15 * fill); x.clip(); x.fillStyle = W(0.12 * a); x.fill(BODY); x.fillRect(5.6, 6, 12.8, 16); x.restore(); }
    x.stroke(BODY);
    x.save(); x.translate(3, 6); x.rotate(-lid * 0.6); x.translate(-3, -6); x.stroke(LID); x.restore();
    x.restore();
  }
  function screen(k, now) {
    x.save(); rr(D.x, D.y, D.w, D.h, 5); x.clip();
    const bg = x.createRadialGradient(D.x + D.w / 2, D.y + D.h * 0.45, 20, D.x + D.w / 2, D.y + D.h / 2, D.w * 0.7);
    bg.addColorStop(0, "#1b1b1e"); bg.addColorStop(1, "#0e0e10");
    x.fillStyle = bg; x.fillRect(D.x, D.y, D.w, D.h);
    const CX = D.x + D.w / 2, CY = D.y + D.h / 2;
    const copyK = span(k, 0.08, 0.3), scanK = inout(span(k, 0.33, 0.52));
    const scanY = D.y - 10 + scanK * (D.h + 20);
    // Trying to get out: three pushes, each towards one edge. The hive swells
    // that way, meets the edge of the screen, and springs back.
    const PUSH = [[0.54, 1, 0], [0.585, -1, 0], [0.63, 0, -1]];
    let px0 = 0, py0 = 0, wallA = 0, wall = null;
    for (const [at, dx, dy] of PUSH) {
      const u = span(k, at, at + 0.04);
      if (u <= 0 || u >= 1) continue;
      // Out fast, held by the edge, back with a little bounce.
      const f = u < 0.35 ? ease(u / 0.35) : 1 - inout((u - 0.35) / 0.65) * (1 + 0.15 * Math.sin((u - 0.35) / 0.65 * Math.PI));
      px0 = dx * f; py0 = dy * f; wallA = f; wall = [dx, dy];
    }
    // The all-clear: from the centre cell, a green ripple through the hive.
    const okK = span(k, 0.67, 0.7), okOut = span(k, 0.74, 0.77);
    const ripple = span(k, 0.675, 0.75);
    const centre = CELLS_C;
    // Erase.
    const binIn = ease(span(k, 0.77, 0.8)), binOut = inout(span(k, 0.95, 0.99));
    const lid = ease(span(k, 0.79, 0.81)) * (1 - inout(span(k, 0.9, 0.915)));
    const squash = Math.sin(span(k, 0.915, 0.94) * Math.PI) * (1 - span(k, 0.93, 0.945) * 0.5);
    const fillUp = span(k, 0.81, 0.9) * (1 - span(k, 0.92, 0.95));
    const wave = span(k, 0.925, 1.0), waveR = wave * Math.hypot(D.w, D.h) * 0.85;
    const idle = 0.065 + 0.02 * Math.sin(now / 1800);
    for (const cl of cells) {
      const arrive = cl.data ? ease(span(copyK, cl.delay * 0.75, cl.delay * 0.75 + 0.22)) : 0;
      const checked = k > 0.33 && k < 0.96 && scanY > cl.y;
      const toBin = Math.hypot(cl.x - BIN.x, cl.y - BIN.y) / Math.hypot(D.w / 2, D.h);
      const go = inout(span(k, 0.81 + toBin * 0.07, 0.81 + toBin * 0.07 + 0.045));
      const has = arrive * (1 - go);
      // Where this cell is pushed: more the nearer it is to the edge pushed.
      const reach = wall ? Math.max(0, ((cl.x - CX) * wall[0] / (D.w / 2)) + ((cl.y - CY) * wall[1] / (D.h / 2))) : 0;
      const ox = px0 * reach * 14, oy = py0 * reach * 14;
      const X = cl.x + ox, Y = cl.y + oy;
      const dc = Math.hypot(cl.x - centre.x, cl.y - centre.y);
      const rip = ripple > 0 && ripple < 1 ? Math.max(0, 1 - Math.abs(dc - ripple * 300) / 40) * (1 - ripple) : 0;
      const wv = wave > 0 && wave < 1 ? Math.max(0, 1 - Math.abs(Math.hypot(cl.x - BIN.x, cl.y - BIN.y) - waveR) / 34) * (1 - wave) : 0;
      hex(X, Y, HR - 0.5);
      if (checked && has > 0) { x.fillStyle = G(0.045 * has); x.fill(); }
      if (rip > 0) { x.fillStyle = G(0.16 * rip); x.fill(); }
      if (wv > 0) { x.fillStyle = W(0.05 * wv); x.fill(); }
      const press = wall ? reach * wallA : 0;
      x.strokeStyle = rip > 0.05 ? G(0.25 + 0.5 * rip) : checked ? G((0.1 + 0.22 * Math.max(has, cl.data ? 0 : 0.3)) * (1 + press)) : W((idle + 0.05 * has + 0.25 * wv) * (1 + 1.5 * press));
      x.lineWidth = 1; x.stroke();
      if (!arrive || go >= 1) continue;
      let px = X + Math.cos(now / 1400 + cl.ph) * 2, py = Y + Math.sin(now / 1600 + cl.ph) * 2;
      if (arrive < 1) { const sx = D.x + D.w - 20, sy = D.y + D.h + 6; px = sx + (X - sx) * arrive; py = sy + (Y - sy) * arrive; }
      let sz = 1.8;
      if (go > 0) {
        const bez = (u, p0x, p0y) => { const mx = (p0x + BIN.x) / 2, my = Math.min(p0y, BIN.y) - 46, v = 1 - u; return [v * v * p0x + 2 * v * u * mx + u * u * BIN.x, v * v * p0y + 2 * v * u * my + u * u * (BIN.y - 10)]; };
        const [hx, hy] = bez(go, px, py), [tx, ty] = bez(Math.max(0, go - 0.12), px, py);
        const tr = x.createLinearGradient(tx, ty, hx, hy); tr.addColorStop(0, W(0)); tr.addColorStop(1, W(0.45 * (1 - go)));
        x.strokeStyle = tr; x.lineWidth = 1.6 * (1 - 0.5 * go); x.lineCap = "round";
        x.beginPath(); x.moveTo(tx, ty); x.lineTo(hx, hy); x.stroke();
        px = hx; py = hy; sz = 1.8 * (1 - 0.5 * go);
      }
      x.fillStyle = W(0.85 * (go > 0.92 ? (1 - go) / 0.08 : 1)); x.beginPath(); x.arc(px, py, sz, 0, 7); x.fill();
    }
    // The screen's edge, where a push meets it.
    if (wall && wallA > 0.05) {
      const [dx, dy] = wall, a = 0.5 * wallA;
      // A soft round glow on the inside of the edge, at the middle of it.
      const ex = dx > 0 ? D.x + D.w : dx < 0 ? D.x : D.x + D.w / 2, ey = dy ? D.y : D.y + D.h / 2;
      const rg = x.createRadialGradient(ex, ey, 0, ex, ey, dx ? D.h * 0.45 : D.w * 0.3);
      rg.addColorStop(0, W(0.16 * a)); rg.addColorStop(1, W(0));
      x.save(); x.translate(ex, ey); x.scale(dx ? 0.35 : 1, dx ? 1 : 0.35); x.translate(-ex, -ey);
      x.fillStyle = rg; x.fillRect(D.x - D.w, D.y - D.h, D.w * 3, D.h * 3); x.restore();
      // A short bright mark where the hive presses, fading towards its ends,
      // kept well clear of the rounded corners.
      const seg = (x0, y0, x1, y1) => {
        const lg = x.createLinearGradient(x0, y0, x1, y1);
        lg.addColorStop(0, W(0)); lg.addColorStop(0.5, W(a)); lg.addColorStop(1, W(0));
        x.strokeStyle = lg; x.lineWidth = 2; x.lineCap = "round";
        x.beginPath(); x.moveTo(x0, y0); x.lineTo(x1, y1); x.stroke();
      };
      if (dx > 0) seg(D.x + D.w - 1.5, D.y + D.h * 0.2, D.x + D.w - 1.5, D.y + D.h * 0.8);
      else if (dx < 0) seg(D.x + 1.5, D.y + D.h * 0.2, D.x + 1.5, D.y + D.h * 0.8);
      else seg(D.x + D.w * 0.2, D.y + 1.5, D.x + D.w * 0.8, D.y + 1.5);
    }
    // During the copy, a thin line at the foot of the screen.
    if (k > 0.07 && k < 0.32) {
      const a = 1 - span(k, 0.3, 0.32);
      x.fillStyle = W(0.06 * a); x.fillRect(D.x + 24, D.y + D.h - 12, D.w - 48, 2);
      x.fillStyle = G(0.75 * a); x.fillRect(D.x + 24, D.y + D.h - 12, (D.w - 48) * copyK, 2);
    }
    // The scan line.
    if (k > 0.33 && k < 0.52 && !still) {
      const g = x.createLinearGradient(0, scanY - 30, 0, scanY); g.addColorStop(0, G(0)); g.addColorStop(1, G(0.1));
      x.fillStyle = g; x.fillRect(D.x, scanY - 30, D.w, 30);
      x.fillStyle = G(0.7); x.fillRect(D.x, scanY - 0.5, D.w, 1);
    }
    // The all-clear lives in the hive: the centre cell fills green and the tick is drawn in it.
    const ok = okK * (1 - okOut);
    if (ok > 0) {
      const c0 = centre, sc = 0.85 + 0.15 * ease(okK);
      hex(c0.x, c0.y, (HR + 1) * sc); x.fillStyle = `rgba(18,122,61,${0.9 * ok})`; x.fill();
      x.strokeStyle = G(ok); x.lineWidth = 1.5; x.stroke();
      const tk = ease(span(k, 0.68, 0.71));
      x.strokeStyle = W(ok); x.lineWidth = 2.2; x.lineCap = "round"; x.lineJoin = "round";
      const s = HR * 0.42;
      x.beginPath(); x.moveTo(c0.x - s, c0.y);
      x.lineTo(c0.x - s + s * 0.7 * Math.min(1, tk * 2), c0.y + s * 0.7 * Math.min(1, tk * 2));
      if (tk > 0.5) x.lineTo(c0.x - s * 0.3 + s * 1.5 * (tk - 0.5) * 2, c0.y + s * 0.7 - s * 1.5 * (tk - 0.5) * 2);
      x.stroke();
    }
    bin(binIn * (1 - binOut), lid, squash, fillUp);
    const puff = span(k, 0.915, 0.97);
    if (puff > 0 && puff < 1) for (let i = 0; i < 9; i++) {
      const a0 = -Math.PI / 2 + (i - 4) * 0.28, r0 = 12 + ease(puff) * (24 + (i % 3) * 8);
      x.fillStyle = W(0.5 * (1 - puff)); x.fillRect(BIN.x + Math.cos(a0) * r0 - 1, BIN.y - 8 + Math.sin(a0) * r0 - 1, 2, 2);
    }
    const gl = x.createLinearGradient(D.x, D.y, D.x + D.w, D.y + D.h);
    gl.addColorStop(0, "rgba(255,255,255,.05)"); gl.addColorStop(0.45, "rgba(255,255,255,0)");
    x.fillStyle = gl; x.fillRect(D.x, D.y, D.w, D.h);
    x.restore();
  }
  function frame(now) {
    requestAnimationFrame(frame);
    if (!visible) return;
    const run = started ? now - t0 : 0;
    const k = still ? 0.5 : (run % LOOP) / LOOP;
    const first = !still && run < LOOP;
    x.setTransform(d * s, 0, 0, d * s, d * ox, d * oy);
    x.clearRect(-ox / s - 40, -oy / s - 40, c.width / d / s + 80, c.height / d / s + 80);
    // Before it starts: the laptop alone, the cable still out of the window.
    laptop(started || still ? k : 0, now, first);
    screen(started || still ? k : 0, now);
  }
  requestAnimationFrame(frame);
}

/* ---------- The Enigm banner: the globe from the Enigm artwork, with
   messages travelling along its arcs and the cities breathing ---------- */
{
  const sect = document.querySelector(".final");
  const c = sect.querySelector(".earth"), x = c.getContext("2d");
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const TAU = Math.PI * 2;
  const globe = new Image(); globe.src = "/web/assets/earth.jpg";
  // Places in the artwork (pixels of the 2000×475 crop): its lit cities.
  const NODES = [[60, 290], [500, 260], [610, 190], [750, 324], [576, 406], [1260, 236], [1456, 184], [1790, 374], [1930, 330], [1100, 300], [880, 420], [1520, 430], [300, 420]];
  // The arcs drawn in the artwork, traced so a light can run along them,
  // plus a few new ones between the same cities.
  const ROUTES = [[0, 1, 80], [2, 6, 170], [1, 4, 60], [3, 9, 110], [5, 8, 150], [6, 7, 120], [12, 4, 120], [4, 10, 90], [9, 11, 130], [3, 5, 140], [10, 7, 160], [2, 3, 70]];
  let seed = 3;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const stars = Array.from({ length: 220 }, () => ({ x: rnd(), y: rnd(), s: rnd() < 0.08 ? 1.5 : 0.6 + rnd() * 0.5, ph: rnd() * TAU, sp: 0.4 + rnd() * 1.2 }));
  let w, h, d, k, gx, gy, visible = false, t0 = 0;
  function size() {
    d = Math.min(2, devicePixelRatio || 1);
    w = c.clientWidth; h = c.clientHeight;
    c.width = w * d; c.height = h * d;
    k = Math.max(w, 1100) / 2000;
    gx = w / 2 - 1000 * k; gy = h - 475 * k;
  }
  size(); addEventListener("resize", size);
  new IntersectionObserver((e) => { visible = e[0].isIntersecting; if (visible && !t0) { t0 = performance.now(); sect.classList.add("in"); } }, { threshold: 0.15 }).observe(sect);
  const P = (i) => [gx + NODES[i][0] * k, gy + NODES[i][1] * k];
  const bez = (a, b, lift, u) => {
    const mx = (a[0] + b[0]) / 2, my = Math.min(a[1], b[1]) - lift * k * 1.6, v = 1 - u;
    return [v * v * a[0] + 2 * v * u * mx + u * u * b[0], v * v * a[1] + 2 * v * u * my + u * u * b[1]];
  };
  const runs = ROUTES.map((r, i) => ({ r, at: i * 1700 + rnd() * 900, life: 3800 + rnd() * 1600, back: rnd() < 0.5 }));
  function frame(now) {
    requestAnimationFrame(frame);
    if (!visible) return;
    const T = still ? 4000 : now - t0;
    const intro = Math.min(1, T / 1600), ease = 1 - Math.pow(1 - intro, 3);
    x.setTransform(d, 0, 0, d, 0, 0);
    x.clearRect(0, 0, w, h);
    const rimY = gy + 105 * k;
    for (const s of stars) {
      const sy = s.y * h;
      if (sy > rimY) continue;
      const tw = still ? 0.7 : 0.4 + 0.6 * Math.abs(Math.sin(now / 1000 * s.sp + s.ph));
      x.fillStyle = `rgba(255,255,255,${0.45 * tw * ease})`;
      x.fillRect(s.x * w, sy, s.s, s.s);
    }
    // The globe rises a little into place, then breathes very slowly.
    const lift = (1 - ease) * 40 + (still ? 0 : Math.sin(now / 6000) * 2);
    if (globe.complete) {
      x.globalAlpha = 0.62 * ease; x.drawImage(globe, gx, gy + lift, 2000 * k, 475 * k); x.globalAlpha = 1;
      // The sides sink into the night, so only the middle of the globe glows.
      const side = x.createLinearGradient(0, 0, w, 0);
      side.addColorStop(0, "rgba(0,0,0,0.75)"); side.addColorStop(0.28, "rgba(0,0,0,0)"); side.addColorStop(0.72, "rgba(0,0,0,0)"); side.addColorStop(1, "rgba(0,0,0,0.75)");
      x.fillStyle = side; x.fillRect(0, gy + lift, w, h - gy - lift);
    }
    // Its top edge fades into the sky.
    const fade = x.createLinearGradient(0, gy + lift, 0, gy + lift + 140 * k);
    fade.addColorStop(0, "#000"); fade.addColorStop(1, "rgba(0,0,0,0)");
    x.fillStyle = fade; x.fillRect(0, gy + lift - 1, w, 140 * k + 1);
    x.save(); x.translate(0, lift);
    // Cities breathe.
    NODES.forEach((n, i) => {
      const [px, py] = P(i);
      const b = still ? 0.6 : 0.5 + 0.5 * Math.sin(now / 1300 + i * 1.7);
      const g = x.createRadialGradient(px, py, 0, px, py, 14 * k + 6);
      g.addColorStop(0, `rgba(255,255,255,${0.35 * b * ease})`); g.addColorStop(1, "rgba(255,255,255,0)");
      x.fillStyle = g; x.fillRect(px - 30, py - 30, 60, 60);
    });
    // Messages: a light with a fine trail runs along each arc, then rests.
    if (!still) for (const run of runs) {
      let u = (now - t0 - run.at) / run.life;
      if (u < 0) continue;
      if (u >= 1) { run.at = now - t0 + 1500 + rnd() * 5000; run.life = 3800 + rnd() * 1600; run.back = rnd() < 0.5; continue; }
      const [ia, ib, lf] = run.r;
      const a = P(run.back ? ib : ia), b = P(run.back ? ia : ib);
      const head = Math.min(1, u * 1.25), tail = Math.max(0, head - 0.35);
      const fadeOut = u > 0.8 ? 1 - (u - 0.8) / 0.2 : 1;
      x.lineCap = "round";
      for (let s = 0; s < 24; s++) {
        const u0 = tail + (head - tail) * (s / 24), u1 = tail + (head - tail) * ((s + 1) / 24);
        const [x0, y0] = bez(a, b, lf, u0), [x1, y1] = bez(a, b, lf, u1);
        x.strokeStyle = `rgba(255,255,255,${0.5 * (s / 24) * fadeOut})`; x.lineWidth = 1.2;
        x.beginPath(); x.moveTo(x0, y0); x.lineTo(x1, y1); x.stroke();
      }
      const [hx, hy] = bez(a, b, lf, head);
      const g = x.createRadialGradient(hx, hy, 0, hx, hy, 8);
      g.addColorStop(0, `rgba(255,255,255,${0.95 * fadeOut})`); g.addColorStop(1, "rgba(255,255,255,0)");
      x.fillStyle = g; x.fillRect(hx - 8, hy - 8, 16, 16);
      // It lands with a small flash.
      if (head >= 1) {
        const f = Math.min(1, (u * 1.25 - 1) / 0.25), r = 4 + f * 18;
        x.strokeStyle = `rgba(255,255,255,${0.45 * (1 - f)})`; x.lineWidth = 1;
        x.beginPath(); x.arc(b[0], b[1], r, 0, TAU); x.stroke();
      }
    }
    x.restore();
  }
  requestAnimationFrame(frame);
}

/* ---------- Reveals, counts and the families bar ---------- */
const io = new IntersectionObserver((entries) => entries.forEach((e) => {
  if (!e.isIntersecting) return;
  e.target.classList.add("in");
  io.unobserve(e.target);
}), { rootMargin: "0px 0px -12% 0px" });
document.querySelectorAll(".rv, .share, .paper").forEach((el) => io.observe(el));
document.querySelectorAll("[data-count]").forEach((el) => {
  const to = Number(el.dataset.count);
  new IntersectionObserver((e, o) => {
    if (!e[0].isIntersecting) return; o.disconnect();
    if (reduce) { el.textContent = fmt(to); return; }
    const t0 = performance.now();
    const run = (now) => { const q = clamp((now - t0) / 1600); el.textContent = fmt(Math.round(to * (1 - Math.pow(1 - q, 4)))); if (q < 1) requestAnimationFrame(run); };
    requestAnimationFrame(run);
  }).observe(el);
});
// Pointing at a family lights its share of the bar.
const segs = [...document.querySelectorAll(".share i")];
document.querySelectorAll(".fam-list li").forEach((li) => {
  const f = Number(li.dataset.fam);
  li.addEventListener("pointerenter", () => { segs.forEach((s) => s.classList.toggle("hot", Number(s.dataset.fam) === f)); li.classList.add("hot"); });
  li.addEventListener("pointerleave", () => { segs.forEach((s) => s.classList.remove("hot")); li.classList.remove("hot"); });
});

/* ---------- FAQ: by moment, or by words ---------- */
const items = [...document.querySelectorAll(".faq details")];
const none = document.querySelector(".faq .none");
const input = document.querySelector(".pill .find input");
let group = "todas";
const norm = (s) => s.toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "");
const wordsOf = (s) => norm(s).split(/\s+/).filter(Boolean);
// Where the words appear in a text, whatever its accents and capitals, in
// order and with those that overlap as one.
function matches(text, words) {
  let plain = "";
  const at = [];
  [...text].reduce((pos, ch) => {
    const n = norm(ch);
    for (let k = 0; k < n.length; k++) at.push([pos, pos + ch.length]);
    plain += n;
    return pos + ch.length;
  }, 0);
  const found = words.flatMap((w) => {
    const out = [];
    for (let k = plain.indexOf(w); k >= 0; k = plain.indexOf(w, k + w.length)) out.push([at[k][0], at[k + w.length - 1][1]]);
    return out;
  }).sort((a, b) => a[0] - b[0]);
  return found.reduce((out, [from, to]) => {
    const prev = out[out.length - 1];
    if (prev && from <= prev[1]) prev[1] = Math.max(prev[1], to);
    else out.push([from, to]);
    return out;
  }, []);
}
// Marks the words in the questions shown and their answers.
let marked = "";
function mark(words, shown) {
  const now = words.join(" ") + "|" + shown.map((d) => items.indexOf(d)).join();
  if (now === marked) return;
  marked = now;
  listBox.querySelectorAll("mark").forEach((m) => {
    const parent = m.parentNode;
    m.replaceWith(m.textContent);
    parent.normalize();
  });
  if (!words.length) return;
  for (const d of shown) {
    const walk = document.createTreeWalker(d, NodeFilter.SHOW_TEXT), texts = [];
    while (walk.nextNode()) texts.push(walk.currentNode);
    for (const n of texts) {
      // From the last to the first, so the earlier places stay right.
      for (const [from, to] of matches(n.data, words).reverse()) {
        const r = new Range(), m = document.createElement("mark");
        r.setStart(n, from);
        r.setEnd(n, to);
        m.translate = false;
        r.surroundContents(m);
      }
    }
  }
}
// Filtering changes the list in one calm movement: the questions fade out,
// the new set is put in place, and the list eases to its new height while it
// fades back in. Nothing below jumps. While the set stays the same, only the
// marks follow the typing.
const EASE = "cubic-bezier(.22,1,.36,1)";
const listBox = document.querySelector(".faq");
const opened = new Set(); // Answers a search opened; they close with it.
let shownKey = items.map(() => 1).join(""), busy = null;
function unfold(d) {
  const body = d.querySelector("p");
  body._a && body._a.cancel();
  d.open = true;
  d.classList.remove("closing");
  if (reduce) return;
  const pad = getComputedStyle(body).paddingBottom;
  body._a = body.animate([{ height: "0px", paddingBottom: "0px", opacity: 0, transform: "translateY(-4px)" }, { height: body.offsetHeight + "px", paddingBottom: pad, opacity: 1, transform: "none" }], { duration: 420, easing: EASE });
  body._a.onfinish = () => (body._a = null);
}
function instantly(d, open) {
  d.classList.add("instant");
  d.open = open;
  requestAnimationFrame(() => requestAnimationFrame(() => d.classList.remove("instant")));
}
// At once (now) when nobody is looking at the list.
function filter(now = false) {
  const words = wordsOf(input.value);
  const has = (text) => { const n = norm(text); return words.every((w) => n.includes(w)); };
  const want = items.map((d) => (group === "todas" || d.dataset.g === group) && has(d.textContent));
  const shown = items.filter((_, i) => want[i]);
  // An answer opens when the words are in it and not all in its question.
  const toOpen = words.join("").length < 2 ? [] : shown.filter((d) => !has(d.querySelector("summary").textContent));
  const key = want.map(Number).join("");
  const texts = () => {
    if (!shown.length) none.querySelector("b").textContent = input.value.trim();
    mark(words.filter((w) => w.length > 1), shown);
  };
  const tidy = () => {
    opened.forEach((d) => { if (!toOpen.includes(d)) { instantly(d, false); opened.delete(d); } });
    listBox.classList.toggle("searching", words.length > 0);
  };
  if (key === shownKey && !now) {
    if (!busy?.leaving) tidy();
    toOpen.filter((d) => !d.open).forEach((d) => { opened.add(d); unfold(d); });
    if (busy?.leaving) busy.after = texts;
    else texts();
    return;
  }
  shownKey = key;
  const apply = () => {
    items.forEach((d, i) => { d.hidden = !want[i]; });
    tidy();
    toOpen.filter((d) => !d.open).forEach((d) => { opened.add(d); instantly(d, true); });
    none.hidden = shown.length > 0;
    (busy?.after ?? texts)();
  };
  if (reduce || now) {
    busy?.all.forEach((a) => a.cancel());
    busy = null;
    listBox.style.height = listBox.style.overflow = "";
    return apply();
  }
  // A change half-way carries on from what is on screen.
  const from = listBox.getBoundingClientRect().height, dim = getComputedStyle(listBox).opacity;
  busy?.all.forEach((a) => a.cancel());
  listBox.style.height = from + "px";
  listBox.style.overflow = "hidden";
  const out = listBox.animate([{ opacity: dim }, { opacity: 0 }], { duration: 140, easing: "ease-out", fill: "forwards" });
  const run = { all: [out], leaving: true };
  busy = run;
  out.onfinish = () => {
    run.leaving = false;
    apply();
    listBox.style.height = "";
    const to = listBox.offsetHeight;
    out.cancel();
    const h = listBox.animate([{ height: from + "px" }, { height: to + "px" }], { duration: 460, easing: EASE });
    const f = listBox.animate([{ opacity: 0, transform: "translateY(6px)" }, { opacity: 1, transform: "none" }], { duration: 360, easing: EASE, fill: "backwards" });
    run.all = [h, f];
    h.onfinish = () => { listBox.style.overflow = ""; busy = null; };
  };
}
/* Answers open and close smoothly on every browser (Safari on iPhone does
   not animate <details> by itself). */
items.forEach((d) => {
  const sum = d.querySelector("summary"), body = d.querySelector("p");
  sum.addEventListener("click", (e) => {
    if (reduce) return;
    e.preventDefault();
    opened.delete(d);
    if (!d.open || d.classList.contains("closing")) {
      unfold(d);
    } else {
      body._a && body._a.cancel();
      const pad = getComputedStyle(body).paddingBottom;
      const h = body.offsetHeight;
      d.classList.add("closing");
      // Closing mirrors the opening: the text fades first, then the space
      // folds away gently, without the jump of a fast start.
      body._a = body.animate([
        { height: h + "px", paddingBottom: pad, opacity: 1, transform: "none", offset: 0 },
        { height: h * 0.8 + "px", paddingBottom: pad, opacity: 0, transform: "translateY(-4px)", offset: 0.35 },
        { height: "0px", paddingBottom: "0px", opacity: 0, transform: "translateY(-4px)", offset: 1 },
      ], { duration: 460, easing: "cubic-bezier(.45, 0, .25, 1)" });
      body._a.onfinish = () => { d.open = false; d.classList.remove("closing"); body._a = null; };
    }
  });
});

/* In the FAQ the menu becomes its search: the logo stays, the links give
   way to the search box, and a filter button on the right opens the tags. */
{
  const pill = document.querySelector(".pill");
  const find = pill.querySelector(".find");
  const filt = pill.querySelector(".filt");
  const tag = pill.querySelector(".on-tag");
  const tags = document.getElementById("faq-tags");
  const faq = document.getElementById("faq");
  const list = faq.querySelector(".faq");
  let mode = false;
  const morph = (on) => Menu.morph(() => {
    pill.classList.toggle("faq-mode", on);
    find.hidden = !on;
    if (!on) { showTags(false); input.blur(); }
  });
  const thl = tags.querySelector(".thl");
  const placeTag = (b, now) => {
    if (now) thl.style.transition = "none";
    thl.style.setProperty("--x", b.offsetLeft + "px");
    thl.style.setProperty("--w", b.offsetWidth + "px");
    if (now) { thl.offsetWidth; thl.style.transition = ""; }
  };
  const chosen = () => tags.querySelector('button[aria-pressed="true"]');
  tags.querySelectorAll("button").forEach((b) => b.addEventListener("pointerenter", () => placeTag(b)));
  tags.addEventListener("pointerleave", () => placeTag(chosen()));
  const showTags = (on) => {
    tags.hidden = !on;
    filt.setAttribute("aria-expanded", String(on));
    if (on) {
      const r = pill.getBoundingClientRect();
      tags.style.setProperty("--r", Math.max(12, innerWidth - r.right) + "px");
      placeTag(chosen(), true);
    }
  };
  // Away from the questions the search starts over: the menu is the usual
  // one again and, once the page is still, every question is back. If they
  // are above, the page keeps its place.
  let idle = 0;
  const restore = () => {
    const above = list.getBoundingClientRect().bottom < innerHeight * 0.5, before = list.offsetHeight;
    filter(true);
    if (above) scrollBy({ top: list.offsetHeight - before, behavior: "instant" });
  };
  const startOver = () => {
    clearTimeout(typing);
    if (!input.value && group === "todas") return;
    input.value = "";
    choose(tags.querySelector('[data-g="todas"]'));
    idle = setTimeout(() => { idle = 0; restore(); }, 180);
  };
  addEventListener("scroll", () => {
    if (idle) { clearTimeout(idle); idle = setTimeout(() => { idle = 0; restore(); }, 180); }
    // It leaves a little later than it comes, so it never flickers at the
    // edge, and later still while the search is in use.
    const r = faq.getBoundingClientRect(), used = document.activeElement === input || !!input.value;
    const top = !mode ? 150 : used ? innerHeight * 0.5 : 220;
    const on = r.top < top && r.bottom > innerHeight * (mode ? 0.22 : 0.3);
    if (on === mode) return;
    mode = on;
    morph(on);
    if (!on) startOver();
  }, { passive: true });
  // Reading the results puts the keyboard away.
  addEventListener("touchmove", (e) => { if (document.activeElement === input && !pill.contains(e.target)) input.blur(); }, { passive: true });
  filt.addEventListener("click", (e) => { e.stopPropagation(); input.blur(); showTags(tags.hidden); });
  document.addEventListener("click", (e) => { if (!tags.hidden && !tags.contains(e.target)) showTags(false); });
  addEventListener("keydown", (e) => { if (e.key === "Escape" && !tags.hidden) { showTags(false); filt.focus(); } });
  const choose = (b) => {
    group = b.dataset.g;
    tags.querySelectorAll("button").forEach((o) => o.setAttribute("aria-pressed", String(o === b)));
    tag.textContent = group === "todas" ? "" : b.textContent;
    filt.classList.toggle("set", group !== "todas");
    placeTag(b);
  };
  tags.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
    choose(b);
    setTimeout(() => showTags(false), reduce ? 0 : 260);
    filter();
    bringList();
  }));
  // Results start at the top of the list, wherever the page was.
  const bringList = () => {
    const top = list.getBoundingClientRect().top;
    if (top < 100 || top > innerHeight * 0.6) scrollTo({ top: scrollY + top - 110, behavior: reduce ? "auto" : "smooth" });
  };
  // Typing settles before the list changes, so it moves once, not per key.
  let typing = 0;
  input.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => { filter(); bringList(); }, 180); });
  // From no results, back to every question.
  none.querySelector("button").addEventListener("click", () => {
    clearTimeout(typing);
    input.value = "";
    if (group === "todas") { filter(); bringList(); }
    else tags.querySelector('[data-g="todas"]').click();
  });
}
