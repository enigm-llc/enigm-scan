// Builds the website (dist-web) from the app build (dist) and site/.
//
// The pages are written in Spanish (site/pages). Each other language has a
// dictionary from the Spanish text to its own (site/i18n/<lang>.json), used
// here for the head of each page and in the browser for the rest. English is
// the default and lives at the root; the other languages under /es/, /fr/…
// Each page gets its own title, description, canonical address, language
// alternates, social card and structured data.
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";

const SITE = "https://scan.enigm.io";
const LANGS = ["en", "es", "fr", "de", "it", "pt"];
const LOCALE = { en: "en_GB", es: "es_ES", fr: "fr_FR", de: "de_DE", it: "it_IT", pt: "pt_PT" };
const PAGES = { index: "", download: "download" };
const out = "dist-web";

const version = JSON.parse(readFileSync("releases/manifest.json", "utf8")).version;
const dictionary = Object.fromEntries(
  LANGS.map((lang) => [lang, lang === "es" ? {} : JSON.parse(readFileSync(`site/i18n/${lang}.json`, "utf8"))]),
);
const t = (lang, text) => dictionary[lang][text.replace(/\s+/g, " ").trim()] ?? text;
// content.js is a JSON object assigned to window.SCAN; read it as data.
const content = readFileSync("site/web/content.js", "utf8");
const faq = JSON.parse(content.slice(content.indexOf("{"), content.lastIndexOf("}") + 1)).faq;

const url = (lang, page) => `${SITE}/${lang === "en" ? "" : lang + "/"}${PAGES[page]}`;
// Build-time text of our own, placed in double-quoted attributes and titles:
// these three characters are all that context needs.
// nosemgrep: javascript.audit.detect-replaceall-sanitization.detect-replaceall-sanitization
const escape = (s) => s.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;");

// How the page meets the browser, the same on every page. The site has one
// theme, a light one, and the colour of the bars comes from the stylesheet.
const styles = readFileSync("site/web/styles.css", "utf8");
const barColour = /--browser:\s*(#[0-9a-f]{6});/.exec(styles)[1];
const browser = [
  `<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">`,
  `<meta name="color-scheme" content="light">`,
  `<meta name="theme-color" content="${barColour}">`,
].join("\n");

const meta = JSON.parse(readFileSync("site/pages/meta.json", "utf8"));
// The header mark is drawn inline, from the same file as the standalone asset,
// so the browser paints it at the screen's resolution.
const markSource = readFileSync("site/web/assets/enigm-scan-mark.svg", "utf8");
const mark = markSource
  .replace(/^<svg[^>]*>/, '<svg class="mk" viewBox="0 0 100 100" aria-hidden="true" focusable="false">')
  .trim();

function head(lang, page) {
  const title = t(lang, meta[page].title);
  const description = t(lang, meta[page].description);
  const alt = t(lang, meta[page].imageAlt);
  const image = `${SITE}/web/og/og-${lang}.png`;
  const here = url(lang, page);
  const data = {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "Organization",
        "@id": "https://enigm.io/#org",
        name: "Enigm",
        url: "https://enigm.io",
        logo: `${SITE}/web/assets/enigm-logo-black.svg`,
        sameAs: [
          "https://x.com/enigm_io",
          "https://www.instagram.com/enigm.io/",
          "https://www.linkedin.com/company/enigm-io/",
          "https://www.youtube.com/@Enigm-io",
          "https://github.com/enigm-llc",
        ],
      },
      { "@type": "WebPage", url: here, name: title, description, inLanguage: lang, primaryImageOfPage: image, isPartOf: { "@type": "WebSite", name: "Enigm Scan", url: SITE + "/" } },
      {
        "@type": "SoftwareApplication",
        name: "Enigm Scan",
        applicationCategory: "SecurityApplication",
        operatingSystem: "macOS, Windows, Linux",
        softwareVersion: version,
        inLanguage: LANGS,
        description,
        url: url(lang, "index"),
        downloadUrl: url(lang, "download"),
        offers: { "@type": "Offer", price: "0", priceCurrency: "EUR" },
        publisher: { "@id": "https://enigm.io/#org" },
      },
    ],
  };
  if (page === "index")
    data["@graph"].push({
      "@type": "FAQPage",
      inLanguage: lang,
      mainEntity: faq.map(([q, a]) => ({ "@type": "Question", name: t(lang, q), acceptedAnswer: { "@type": "Answer", text: t(lang, a) } })),
    });
  // Safe inside a script element: no "<" can close it early.
  const structured = JSON.stringify(data).replaceAll("<", String.raw`\u003c`);
  return [
    `<title>${escape(title)}</title>`,
    `<meta name="description" content="${escape(description)}">`,
    `<meta name="application-name" content="Enigm Scan">`,
    `<meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1">`,
    `<link rel="canonical" href="${here}">`,
    ...LANGS.map((other) => `<link rel="alternate" hreflang="${other}" href="${url(other, page)}">`),
    `<link rel="alternate" hreflang="x-default" href="${url("en", page)}">`,
    `<link rel="icon" href="/web/assets/favicon.svg" type="image/svg+xml">`,
    `<link rel="icon" href="/web/assets/favicon-32.png" type="image/png" sizes="32x32" media="(prefers-color-scheme: light)">`,
    `<link rel="icon" href="/web/assets/favicon-dark-32.png" type="image/png" sizes="32x32" media="(prefers-color-scheme: dark)">`,
    `<link rel="apple-touch-icon" href="/web/assets/apple-touch-icon.png">`,
    `<meta property="og:site_name" content="Enigm Scan">`,
    `<meta property="og:title" content="${escape(title)}">`,
    `<meta property="og:description" content="${escape(description)}">`,
    `<meta property="og:type" content="website">`,
    `<meta property="og:url" content="${here}">`,
    `<meta property="og:locale" content="${LOCALE[lang]}">`,
    ...LANGS.filter((other) => other !== lang).map((other) => `<meta property="og:locale:alternate" content="${LOCALE[other]}">`),
    `<meta property="og:image" content="${image}">`,
    `<meta property="og:image:type" content="image/png">`,
    `<meta property="og:image:width" content="1200">`,
    `<meta property="og:image:height" content="630">`,
    `<meta property="og:image:alt" content="${escape(alt)}">`,
    `<meta name="twitter:card" content="summary_large_image">`,
    `<meta name="twitter:site" content="@enigm_io">`,
    `<meta name="twitter:title" content="${escape(title)}">`,
    `<meta name="twitter:description" content="${escape(description)}">`,
    `<meta name="twitter:image" content="${image}">`,
    `<script type="application/ld+json">${structured}</script>`,
  ].join("\n");
}

rmSync(out, { recursive: true, force: true });
// The app build, for the demo of its screens; its own start page is not part of the site.
cpSync("dist", out, { recursive: true, filter: (path) => path !== "dist/index.html" });
cpSync("site/web", `${out}/web`, { recursive: true });
mkdirSync(`${out}/web/i18n`, { recursive: true });
for (const lang of LANGS)
  writeFileSync(`${out}/web/i18n/${lang}.js`, `window.I18N = window.I18N || {};\nwindow.I18N[${JSON.stringify(lang)}] = ${JSON.stringify(dictionary[lang])};\n`);

// Scripts and styles are cached; each address carries a digest of the file,
// so a new version is fetched as soon as it is published.
const versioned = (html) =>
  html.replace(/(src|href)="(\/web\/[^"?]+\.(?:js|css))"/g, (_, attr, path) => {
    const digest = createHash("sha256").update(readFileSync(out + path)).digest("hex").slice(0, 10);
    return `${attr}="${path}?v=${digest}"`;
  });

for (const page of Object.keys(PAGES)) {
  const source = readFileSync(`site/pages/${page}.html`, "utf8");
  for (const lang of LANGS) {
    const html = versioned(source
      .replace('<html lang="es">', `<html lang="${lang}">`)
      .replace("{{browser}}", browser)
      .replace("{{head}}", head(lang, page))
      .replace("{{mark}}", mark)
      .replaceAll("{{lang}}", lang)
      .replaceAll("{{home}}", lang === "en" ? "/" : `/${lang}/`));
    for (const name of ["viewport", "color-scheme", "theme-color", "description"])
      if (html.split(`<meta name="${name}"`).length !== 2) throw new Error(`${lang}/${page}: one <meta name="${name}"> expected`);
    const dir = lang === "en" ? out : `${out}/${lang}`;
    mkdirSync(dir, { recursive: true });
    writeFileSync(`${dir}/${page}.html`, html);
  }
}

const sitemap = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">',
  ...Object.keys(PAGES).flatMap((page) =>
    LANGS.map((lang) =>
      [
        `  <url><loc>${url(lang, page)}</loc>`,
        ...LANGS.map((other) => `    <xhtml:link rel="alternate" hreflang="${other}" href="${url(other, page)}"/>`),
        `    <xhtml:link rel="alternate" hreflang="x-default" href="${url("en", page)}"/>`,
        "  </url>",
      ].join("\n"),
    ),
  ),
  "</urlset>",
].join("\n");
writeFileSync(`${out}/sitemap.xml`, sitemap + "\n");
writeFileSync(`${out}/robots.txt`, `User-agent: *\nAllow: /\nDisallow: /demo\n\nSitemap: ${SITE}/sitemap.xml\n`);
cpSync("site/_headers", `${out}/_headers`);
console.log(`site: ${LANGS.length} languages × ${Object.keys(PAGES).length} pages in ${out}/`);
