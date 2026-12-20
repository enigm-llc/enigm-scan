// Writes intelligence/platform-updates.json: the iOS security releases Apple
// publishes, the latest Android security bulletin, and the phone
// vulnerabilities CISA lists as exploited (Known Exploited Vulnerabilities).
// build-intelligence.mjs signs it into the schema 3 bundle, so the app can
// say whether a phone is behind on security updates without going online.
//
//   node scripts/intel/platform-updates.mjs
//
// Run it before a release; it reads three public pages and nothing else.
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";

const SOURCES = {
  apple: "https://support.apple.com/en-us/100100",
  android: "https://source.android.com/docs/security/bulletin/asb-overview",
  kev: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
};
const OUTPUT = "intelligence/platform-updates.json";
const SINCE = "2022-01-01";
const MONTHS = {
  Jan: "01",
  Feb: "02",
  Mar: "03",
  Apr: "04",
  May: "05",
  Jun: "06",
  Jul: "07",
  Aug: "08",
  Sep: "09",
  Oct: "10",
  Nov: "11",
  Dec: "12",
};

async function get(url) {
  const response = await fetch(url, {
    headers: { "user-agent": "enigm-scan-platform-updates" },
    redirect: "follow",
  });
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  const text = await response.text();
  if (text.length > 16 * 1024 * 1024) throw new Error(`${url}: too large`);
  return text;
}
const text = (html) =>
  html
    .replace(/<[^<>]*>/g, " ")
    .replaceAll("&nbsp;", " ")
    .replaceAll("&amp;", "&")
    .replace(/\s+/g, " ")
    .trim();
const cells = (row) =>
  [...row.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map((m) => text(m[1]));
const rows = (html) =>
  [...html.matchAll(/<tr>([\s\S]*?)<\/tr>/g)].map((m) => cells(m[1]));

/** "09 Nov 2026" → "2026-11-09". */
function appleDate(value) {
  const m = value.match(/^(\d{1,2}) ([A-Z][a-z]{2}) (\d{4})$/);
  return m && MONTHS[m[2]]
    ? `${m[3]}-${MONTHS[m[2]]}-${m[1].padStart(2, "0")}`
    : null;
}

const pages = Object.fromEntries(
  await Promise.all(
    Object.entries(SOURCES).map(async ([name, url]) => [name, await get(url)]),
  ),
);

// iOS releases: "iOS 26.7.3 and iPadOS 26.7.3", with or without security content.
const ios = [];
for (const [name, , date] of rows(pages.apple)) {
  const version = name?.match(
    /^iOS (\d+(?:\.\d+){0,2})(?: and iPadOS [\d.]+)?(?= |$)/,
  )?.[1];
  const day = date && appleDate(date);
  if (!version || !day || day < SINCE) continue;
  ios.push({
    version,
    date: day,
    security: !/no published CVE entries/i.test(name),
  });
}
if (ios.length < 20) throw new Error("Apple's release list did not parse");
const unique = [...new Map(ios.map((r) => [r.version, r])).values()];

// Android: the newest bulletin's patch levels ("2026-11-01 2026-11-05").
const bulletins = rows(pages.android)
  .map(([, , , levels]) => (levels ?? "").match(/\d{4}-\d{2}-\d{2}/g) ?? [])
  .filter((levels) => levels.length);
if (!bulletins.length) throw new Error("Android's bulletin list did not parse");
const latestPatch = bulletins
  .flat()
  .sort((a, b) => a.localeCompare(b))
  .at(-1);

// Exploited vulnerabilities of iPhones and Android phones.
const kev = JSON.parse(pages.kev);
const phone = (v) => {
  const product = `${v.vendorProject} ${v.product}`;
  if (v.vendorProject === "Apple")
    return /iOS|iPadOS|Multiple Products|WebKit/.test(v.product) ? "ios" : null;
  if (v.vendorProject === "Android") return "android";
  if (
    ["Google Pixel", "Google Android", "Samsung Mobile"].some((p) =>
      product.startsWith(p),
    )
  )
    return "android";
  if (/^(Qualcomm|MediaTek) .*(Chipsets|Snapdragon Mobile)/.test(product))
    return "android";
  if (product.startsWith("Arm Mali")) return "android";
  return null;
};
const exploited = { ios: [], android: [] };
for (const v of kev.vulnerabilities ?? []) {
  const platform = phone(v);
  if (
    platform &&
    /^CVE-\d{4}-\d+$/.test(v.cveID) &&
    /^\d{4}-\d{2}-\d{2}$/.test(v.dateAdded)
  )
    exploited[platform].push({ cve: v.cveID, added: v.dateAdded });
}
for (const list of Object.values(exploited))
  list.sort((a, b) => (a.added + a.cve).localeCompare(b.added + b.cve, "en"));

// A page served from a stale cache or cut short must not move the dates
// back: the app would then call an out-of-date phone up to date.
const previous = JSON.parse(readFileSync(OUTPUT, "utf8"));
const newest = (list) =>
  list
    .map((r) => r.date)
    .sort((a, b) => a.localeCompare(b))
    .at(-1) ?? "";
const backwards = [
  ["iOS", newest(unique), newest(previous.ios ?? [])],
  ["Android", latestPatch, previous.android?.latestPatch ?? ""],
  ["KEV", String(kev.catalogVersion ?? ""), previous.kevVersion ?? ""],
].filter(([, now, before]) => now.localeCompare(before) < 0);
for (const [name, now, before] of backwards)
  console.error(`${name}: ${now} is older than the ${before} already recorded`);
if (backwards.length)
  throw new Error("A source went back in time; run again later");

const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const out = {
  checked: new Date().toISOString().slice(0, 10),
  sources: Object.fromEntries(
    Object.entries(SOURCES).map(([name, url]) => [
      name,
      { url, sha256: sha256(pages[name]) },
    ]),
  ),
  kevVersion: String(kev.catalogVersion ?? ""),
  ios: unique,
  android: { latestPatch },
  exploited,
};
writeFileSync(OUTPUT, JSON.stringify(out, null, 2) + "\n");
console.log(
  JSON.stringify({
    ios: unique.length,
    latestIos: unique.map((r) => r.version).slice(0, 3),
    latestPatch,
    exploited: { ios: exploited.ios.length, android: exploited.android.length },
  }),
);
