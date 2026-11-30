/* Download page: the right file for this computer, a laptop that shows what
   happens, then how to open it. */
// What each computer gets. The files themselves, their size and their
// fingerprint come from the published manifest, the same one the app reads.
const FILES = [
  { platform: "macOS", arch: "arm64", label: "Mac con Apple Silicon", open: "Abre el archivo .dmg y haz doble clic en Enigm Scan.", ext: ".dmg", os: "mac" },
  { platform: "macOS", arch: "x64", label: "Mac con Intel", open: "Abre el archivo .dmg y haz doble clic en Enigm Scan.", ext: ".dmg", os: "mac" },
  { platform: "Windows", arch: "x64", label: "Windows x64", open: "Descomprime el archivo .zip y abre Enigm Scan.", ext: ".zip", os: "windows" },
  { platform: "Linux", arch: "x64", label: "Linux x64", open: "Da permiso de ejecución al AppImage y ábrelo.", ext: ".AppImage", os: "linux" },
];
let version = "";
const BASE = "/downloads/";
const svg = (d, size = 16, sw = 1.8) => `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
const osIcon = (os, size = 16) => `<i class="os-icon" style="--src:url(/web/assets/${os === "mac" ? "apple" : os}.svg);width:${size}px;height:${size}px" aria-hidden="true"></i>`;
const SHARE = '<path d="M4 12v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8"/><polyline points="16 6 12 2 8 6"/><line x1="12" x2="12" y1="2" y2="15"/>';
const COPY = '<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>';
const MAIL = '<rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>';
const ARROW_RIGHT = '<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>';
const DOWNLOAD = '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>';
const CHEVRON = '<path d="m6 9 6 6 6-6"/>';
const CHECK = '<path d="M20 6 9 17l-5-5"/>';
const UNDO = '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>';
const FILE = '<path d="M10 12v-1"/><path d="M10 18v-2"/><path d="M10 7V6"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M15.5 22H18a2 2 0 0 0 2-2V7l-5-5H6a2 2 0 0 0-2 2v16a2 2 0 0 0 .274 1.01"/><circle cx="10" cy="20" r="2"/>';

const ua = navigator.userAgent;
let file = /Windows/i.test(ua) ? FILES[2] : /Linux|X11/i.test(ua) && !/Android/i.test(ua) ? FILES[3] : FILES[0];
// A Mac says whether it has Apple Silicon or Intel only when asked.
navigator.userAgentData?.getHighEntropyValues?.(["platform", "architecture"]).then((info) => {
  if (info.platform === "macOS" && info.architecture === "x86") choose(FILES[1]);
}).catch(() => {});

document.getElementById("main").innerHTML = `
<section class="dl-hero">
  <div class="dl-grid">
    <div class="dl-words">
      <div class="dl-view dl-desk" data-view="get">
        <h1 class="dl-swap"><span data-step="get">Primero, la app</span><span data-step="open" aria-hidden="true">Ahora, ábrela</span></h1>
        <p class="dl-lede dl-swap"><span data-step="get">Enigm Scan es una app pequeña, sin instalación, que analiza tu móvil desde tu ordenador. Ábrela y te guía paso a paso. Tus datos nunca salen de tu ordenador.</span><span data-step="open" aria-hidden="true"><span class="dl-open-how"></span> Al abrirla, la app te guía paso a paso.</span></p>
        <div class="dl-slot dl-swap">
          <div class="dl-actions" data-step="get">
            <div class="dl-os">
              <button class="dl-os-btn" type="button" aria-haspopup="listbox" aria-expanded="false"><span class="ico"></span><span class="name"></span>${svg(CHEVRON, 14, 2)}</button>
              <div class="dl-os-list" role="listbox" hidden>${FILES.map((f, i) => `<button type="button" role="option" data-i="${i}">${osIcon(f.os, 15)}<span>${f.label}</span><i class="ck">${svg(CHECK, 14, 2.2)}</i></button>`).join("")}</div>
            </div>
            <a class="go dl-go" href="#" download>Descargar Enigm Scan<span class="disc">${svg(DOWNLOAD, 20, 2)}</span></a>
          </div>
          <div class="dl-file" data-step="open" aria-hidden="true">
            <span class="dl-file-icon"><img src="/web/assets/enigm-scan-app-icon.png" alt=""><i>${svg(CHECK, 10, 3.2)}</i></span>
            <span class="dl-file-text"><b>Enigm Scan</b><small><span>Descargado</span><span class="os"></span></small></span>
            <span class="dl-file-actions">
              <a class="dl-again" href="#" download aria-label="Volver a descargar" title="Volver a descargar" tabindex="-1">${svg(DOWNLOAD, 17, 2)}</a>
              <button class="dl-change" type="button" aria-label="Cambiar de ordenador" title="Cambiar de ordenador" tabindex="-1">${svg(UNDO, 17, 2)}</button>
            </span>
          </div>
        </div>
        <p class="dl-sum">
          <span class="dl-meta"></span>
          <span class="dl-hash"><span class="k">SHA-256</span> <code></code> <button class="dl-sha" type="button" aria-label="Copiar la huella SHA-256" title="Copiar la huella SHA-256"><span class="cp">Copiar</span></button></span>
        </p>
      </div>
      <div class="dl-view dl-phone" data-view="phone" hidden>
        <h1>Desde tu ordenador</h1>
        <p class="dl-lede">Enigm Scan analiza tu móvil conectándolo por cable a un ordenador con macOS, Windows o Linux. Envíate el enlace y descárgalo allí.</p>
        <div class="dl-actions">
          <button class="go dl-share" type="button">Enviar el enlace a mi ordenador<span class="disc">${svg(SHARE, 20, 2)}</span></button>
        </div>
        <div class="dl-alt">
          <button class="dl-copy" type="button">${svg(COPY, 16, 2)}<span>Copiar enlace</span></button>
          <a class="dl-mail" href="#">${svg(MAIL, 16, 2)}<span>Por correo</span></a>
        </div>
        <p class="dl-type">O escríbelo en el navegador de tu ordenador:<b class="dl-url"></b></p>
      </div>
    </div>
    <div class="lap" aria-hidden="true">
      <div class="lap-lid">
        <div class="lap-screen">
          <div class="lap-top"></div>
          <div class="lap-dock"></div>
          <div class="lap-get"><span class="lap-app"><img src="/web/assets/enigm-scan-app-icon.png" alt=""></span><b>Enigm Scan</b><span class="lap-prog"><i></i></span></div>
          <div class="lap-win"><div class="lap-win-bar"><span class="lights"><i></i><i></i><i></i></span><span class="ttl">Enigm Scan</span><span class="ctl"><i></i><i></i><i></i></span></div><div class="lap-win-body"><iframe title="Pantalla de bienvenida de Enigm Scan" tabindex="-1" src="/demo?screen=welcome&amp;theme=light&amp;lang=${document.documentElement.lang}"></iframe></div></div>
          <div class="lap-open"><span class="lap-file">${svg(FILE, 30, 1.5)}<small></small></span><span class="lap-step">${svg(ARROW_RIGHT, 18, 2)}</span><span class="lap-app opening"><img src="/web/assets/enigm-scan-app-icon.png" alt=""></span></div>
        </div>
      </div>
      <div class="lap-base"></div>
    </div>
  </div>
</section>
<section class="sec dl-next">
  <div class="wrap">
    <div class="head"><h2 class="title">Después</h2><p class="lede">Del cable al informe en cuatro pasos, todo dentro de tu ordenador.</p></div>
    <ol class="dl-flow">
      ${[
        ["Conectar", "Conecta el móvil con un cable y acepta su aviso.", "Unos segundos"],
        ["Extraer", "Una copia temporal en tu ordenador. Nada sale de él.", "De minutos a una hora"],
        ["Analizar", "Tu ordenador la compara con indicadores de spyware conocido.", "Unos minutos"],
        ["Informe", "Un resultado claro, en PDF si quieres. La copia se borra al terminar.", "Al momento"],
      ].map(([t, d, time], n) => `<li data-n="${n}"><span class="bar"><i></i></span><span class="num">0${n + 1}</span><b>${t}</b><p>${d}</p><span class="time"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>${time}</span></li>`).join("")}
    </ol>
  </div>
</section>`;

const $ = (s) => document.querySelector(s);
const lap = $(".lap"), osBtn = $(".dl-os-btn"), list = $(".dl-os-list");
// Each system's own desktop: macOS menu bar and dock, the Windows taskbar,
// Ubuntu's top bar and side dock. Once opened, Enigm Scan joins the dock.
const APP = '<img src="/web/assets/enigm-scan-app-icon.png" alt="">';
const tiles = (n) => Array.from({ length: n }, (_, i) => `<i class="t${i}"></i>`).join("");
const DESK = {
  mac: { top: '<span class="apple">' + osIcon("mac", 9) + '</span><b></b><b></b><b></b><span class="sp"></span><b class="r"></b><b class="r"></b>', dock: tiles(5) + '<span class="new">' + APP + "</span>" },
  windows: { top: "", dock: '<span class="start">' + osIcon("windows", 8) + "</span>" + tiles(4) + '<span class="new">' + APP + "</span>" },
  linux: { top: '<b class="l"></b><span class="sp"></span><b class="clock"></b><span class="sp"></span><b class="r"></b>', dock: tiles(5) + '<span class="new">' + APP + "</span>" },
};
function choose(f) {
  file = f;
  osBtn.querySelector(".ico").innerHTML = osIcon(f.os, 16);
  osBtn.querySelector(".name").textContent = f.label;
  list.querySelectorAll("button").forEach((b) => b.setAttribute("aria-selected", String(FILES[b.dataset.i] === f)));
  lap.className = "lap os-" + f.os + (lap.classList.contains("is-open") ? " is-open" : "");
  // Each system plays the opening from the start, once.
  lap.classList.remove("play"); void lap.offsetWidth; lap.classList.add("play");
  lap.querySelector(".lap-top").innerHTML = DESK[f.os].top;
  lap.querySelector(".lap-dock").innerHTML = DESK[f.os].dock;
  lap.querySelector(".lap-file small").textContent = f.ext;
  $(".dl-open-how").textContent = f.open;
  describe(f);
}
// The file itself, once the manifest has said which it is.
function describe(f) {
  if (!f.filename) return;
  document.querySelectorAll(".dl-go, .dl-again").forEach((a) => (a.href = BASE + f.filename));
  $(".dl-meta").textContent = `${T("Versión")} ${version} · ${f.ext} · ${Math.round(f.bytes / 1048576)} MB`;
  $(".dl-file .os").textContent = T(f.label);
  $(".dl-hash code").textContent = f.sha256.slice(0, 12) + "…" + f.sha256.slice(-12);
  $(".dl-sha").dataset.full = f.sha256;
}
choose(file);
fetch("/downloads/manifest.json")
  .then((response) => response.json())
  .then((manifest) => {
    version = manifest.version;
    for (const f of FILES) Object.assign(f, manifest.files.find((m) => m.platform === f.platform && m.arch === f.arch) ?? {});
    describe(file);
  })
  .catch(() => {});
const showList = (on) => { list.hidden = !on; osBtn.setAttribute("aria-expanded", String(on)); };
osBtn.addEventListener("click", (e) => { e.stopPropagation(); showList(list.hidden); });
list.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { choose(FILES[b.dataset.i]); showList(false); osBtn.focus(); }));
document.addEventListener("click", () => showList(false));
addEventListener("keydown", (e) => { if (e.key === "Escape") showList(false); });

// After the click the words change in place and the buttons give way to the
// file just downloaded; the laptop moves on to opening it.
const desk = $(".dl-desk");
const step = (name) => {
  desk.dataset.at = name;
  desk.querySelectorAll("[data-step]").forEach((el) => {
    const on = el.dataset.step === name;
    el.toggleAttribute("aria-hidden", !on);
    el.querySelectorAll("a, button").forEach((c) => (on ? c.removeAttribute("tabindex") : c.setAttribute("tabindex", "-1")));
  });
  lap.classList.toggle("is-open", name === "open");
  fit();
};
// Each block takes the height of what it shows, so the box sits as close to
// the words above it as the buttons did; the change in height glides.
const swaps = [...desk.querySelectorAll(".dl-swap")];
const fit = () => swaps.forEach((box) => {
  const shown = box.querySelector(`[data-step="${desk.dataset.at}"]`);
  box.style.height = shown.getBoundingClientRect().height + "px";
});
new ResizeObserver(fit).observe(desk);
step("get");
requestAnimationFrame(() => desk.classList.add("fitted"));
$(".dl-go").addEventListener("click", () => setTimeout(() => step("open"), 300));
$(".dl-change").addEventListener("click", () => { step("get"); osBtn.focus(); });

// The menu, as on the landing: light once the black top is behind, and one
// highlight gliding between the links. Its button joins a quarter of a
// screen later (or halfway through what is left of a short page), so the
// two changes don't land at once.
const header = $(".site-header"), hero = $(".dl-hero");
const tick = () => {
  const turn = hero.offsetHeight - 80;
  const left = document.documentElement.scrollHeight - innerHeight - turn;
  const past = scrollY > turn;
  const offer = scrollY > turn + Math.min(innerHeight * 0.25, Math.max(0, left / 2));
  header.classList.toggle("solid", past);
  if (header.classList.contains("cta") === offer) return;
  header.classList.toggle("cta", offer);
  const btn = header.querySelector(".btn");
  btn.tabIndex = offer ? 0 : -1;
  btn.setAttribute("aria-hidden", String(!offer));
};
addEventListener("scroll", tick, { passive: true });
tick();
{
  const links = [...document.querySelectorAll(".pill .nl")], hl = $(".pill .hl"), box = hl.parentElement;
  const place = (a) => {
    if (!a || !a.offsetParent) { hl.classList.remove("on"); return; }
    hl.style.setProperty("--x", a.offsetLeft + "px");
    hl.style.setProperty("--w", a.offsetWidth + "px");
    hl.classList.add("on");
  };
  links.forEach((a) => { a.addEventListener("pointerenter", () => place(a)); a.addEventListener("focus", () => place(a)); });
  box.addEventListener("pointerleave", () => place(null));
}
// The steps play in turn: the bar of the current one fills, then the next.
// Pointing at a step holds it.
{
  const ol = $(".dl-flow"), items = [...ol.children];
  let cur = 0, timer = 0, held = false;
  const set = (i) => {
    cur = i;
    items.forEach((li, j) => { li.classList.toggle("on", j === i); li.classList.toggle("done", j < i); });
  };
  // Once through: after the last, every step stays filled.
  const next = () => {
    if (held) { timer = setTimeout(next, 600); return; }
    if (cur === items.length - 1) { ol.classList.add("finished"); items.forEach((li) => { li.classList.remove("on"); li.classList.add("done"); }); return; }
    set(cur + 1); timer = setTimeout(next, 3600);
  };
  items.forEach((li, j) => {
    li.addEventListener("pointerenter", () => { if (ol.classList.contains("finished")) return; held = true; ol.classList.add("held"); set(j); });
    li.addEventListener("pointerleave", () => { held = false; ol.classList.remove("held"); });
  });
  // On a phone the steps stand one under another: all shown at once.
  if (matchMedia("(max-width: 560px)").matches) { ol.classList.add("finished"); items.forEach((li) => li.classList.add("done")); }
  else new IntersectionObserver((e, o) => { if (e[0].isIntersecting) { set(0); timer = setTimeout(next, 3600); o.disconnect(); } }, { threshold: 0.4 }).observe(ol);
}
// The menu's button goes back up to the download.
document.querySelector(".pill .btn").addEventListener("click", (e) => { e.preventDefault(); scrollTo({ top: 0, behavior: "smooth" }); });

// The real app window fits its frame.
{
  const body = document.querySelector(".lap-win-body"), fr = body.querySelector("iframe");
  const fit = () => fr.style.setProperty("--k", (body.clientWidth / 1120).toFixed(4));
  new ResizeObserver(fit).observe(body); fit();
}

// The fingerprint copies whole, to check the file once downloaded. Outside
// HTTPS the clipboard API is not available, so a hidden field is used.
const copyText = async (text) => {
  try { if (navigator.clipboard && isSecureContext) { await navigator.clipboard.writeText(text); return true; } } catch {}
  const ta = document.createElement("textarea");
  ta.value = text; ta.setAttribute("readonly", ""); ta.style.cssText = "position:fixed;opacity:0;top:0;left:0";
  document.body.appendChild(ta); ta.select();
  let ok = false; try { ok = document.execCommand("copy"); } catch {}
  ta.remove();
  return ok;
};
document.querySelector(".dl-sha").addEventListener("click", async (e) => {
  const b = e.currentTarget, label = b.querySelector(".cp");
  const ok = await copyText(b.dataset.full);
  label.textContent = ok ? "Copiada" : "Selecciónala";
  b.classList.toggle("done", ok);
  if (!ok) document.querySelector(".dl-hash code").textContent = b.dataset.full;
  clearTimeout(b._t); b._t = setTimeout(() => { label.textContent = "Copiar"; b.classList.remove("done"); }, 1800);
});

/* On a phone there is nothing to download: the app runs on a computer.
   The page helps send its own address there instead. */
{
  const phone = /iPhone|iPod|Android.+Mobile|Mobile.+Firefox/i.test(navigator.userAgent) || matchMedia("(pointer: coarse) and (max-width: 760px)").matches;
  if (phone) {
    const lang = document.documentElement.lang;
    const link = "https://scan.enigm.io/" + (lang === "en" ? "" : lang + "/") + "download";
    const short = link.replace("https://", "");
    document.body.classList.add("dl-on-phone");
    document.querySelectorAll(".dl-view").forEach((v) => (v.hidden = v.dataset.view !== "phone"));
    $(".dl-url").textContent = short;
    const subject = T("Enigm Scan, para descargar en el ordenador");
    $(".dl-mail").href = "mailto:?subject=" + encodeURIComponent(subject) + "&body=" + encodeURIComponent(link);
    const copyBtn = $(".dl-copy"), label = copyBtn.querySelector("span");
    const copied = async () => {
      const ok = await copyText(link);
      label.textContent = T(ok ? "Enlace copiado" : "Selecciona el enlace de abajo");
      copyBtn.classList.toggle("done", ok);
      clearTimeout(copyBtn._t); copyBtn._t = setTimeout(() => { label.textContent = T("Copiar enlace"); copyBtn.classList.remove("done"); }, 2200);
    };
    copyBtn.addEventListener("click", copied);
    $(".dl-share").addEventListener("click", async () => {
      // The phone's own share sheet (AirDrop, messages, mail...). Browsers
      // only offer it over HTTPS.
      if (navigator.share) {
        try { await navigator.share({ title: "Enigm Scan", text: T("Descarga Enigm Scan en tu ordenador:"), url: link }); } catch (e) {}
        return;
      }
      // Only a browser without a share sheet (or a page without HTTPS) gets here.
      copied();
    });
  }
}
