// Writes intelligence/platform-updates.json: the iOS security releases Apple
// publishes, the latest Android security bulletin, and the phone
// vulnerabilities CISA lists as exploited (Known Exploited Vulnerabilities).
// build-intelligence.mjs signs it into the schema 3 bundle, so the app can
// say whether a phone is behind on security updates without going online.
//
//   node scripts/intel/platform-updates.mjs
//   node scripts/intel/platform-updates.mjs --check
//
// Run it before a release; it reads three public pages and nothing else. With
// --check it writes nothing and lists what the last release does not know yet:
// the daily review (check-sources.mjs) tells a maintainer with it.
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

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

/** A page, whole, within a minute. An error of the network names the page. */
async function get(url, again = 0) {
  const load = async () => {
    // Asked again, with an address no cache has seen.
    const response = await fetch(again ? `${url}?again=${Date.now()}` : url, {
      headers: { "user-agent": "enigm-scan-platform-updates" },
      redirect: "follow",
      signal: AbortSignal.timeout(60_000),
    });
    return [response, response.ok ? await response.text() : ""];
  };
  const [response, text] = await load().catch((error) => {
    const late = error.name === "TimeoutError";
    throw new Error(
      `${url}: ${late ? "no answer in time" : "the connection failed"}`,
    );
  });
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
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

/** What the three pages say: iOS releases, Android's latest patch level and
 *  the exploited vulnerabilities of phones. Throws when one does not parse. */
export function readPages(pages) {
  // "iOS 26.7.3 and iPadOS 26.7.3", with or without security content.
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

  // The newest bulletin's patch levels ("2026-11-01 2026-11-05").
  const bulletins = rows(pages.android)
    .map(([, , , levels]) => (levels ?? "").match(/\d{4}-\d{2}-\d{2}/g) ?? [])
    .filter((levels) => levels.length);
  if (!bulletins.length)
    throw new Error("Android's bulletin list did not parse");
  const latestPatch = bulletins
    .flat()
    .sort((a, b) => a.localeCompare(b))
    .at(-1);

  const kev = JSON.parse(pages.kev);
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
  return {
    kevVersion: String(kev.catalogVersion ?? ""),
    ios: [...new Map(ios.map((r) => [r.version, r])).values()],
    android: { latestPatch },
    exploited,
  };
}

/** Which vulnerabilities CISA lists are of a phone. */
function phone(v) {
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
}

// A page served from a stale cache or cut short must not move the dates
// back: the app would then call an out-of-date phone up to date.
const newest = (list) =>
  list
    .map((r) => r.date)
    .sort((a, b) => a.localeCompare(b))
    .at(-1) ?? "";
export function wentBack(previous, found) {
  return [
    ["apple", newest(found.ios), newest(previous.ios ?? [])],
    ["android", found.android.latestPatch, previous.android?.latestPatch ?? ""],
    ["kev", found.kevVersion, previous.kevVersion ?? ""],
  ]
    .filter(([, now, before]) => now.localeCompare(before) < 0)
    .map(([source, now, before]) => ({
      source,
      told: `${source}: an old copy of the page was served (${now}, and ${before} is already recorded)`,
    }));
}

/** What is new since `previous`, one sentence each, for a person to read. */
export function news(previous, found) {
  const out = [];
  const known = new Set((previous.ios ?? []).map((r) => r.version));
  for (const { version, date } of found.ios)
    if (!known.has(version))
      out.push(`Apple: iOS ${version}, of ${date}, is not in the last release`);
  const before = previous.android?.latestPatch ?? "";
  const { latestPatch } = found.android;
  if (latestPatch > before)
    out.push(
      `Android: the ${latestPatch} security patch is newer than the ${before} of the last release`,
    );
  for (const [platform, name] of [
    ["ios", "iPhones"],
    ["android", "Android phones"],
  ]) {
    const listed = new Set(
      (previous.exploited?.[platform] ?? []).map((v) => v.cve),
    );
    const added = found.exploited[platform].filter((v) => !listed.has(v.cve));
    if (added.length)
      out.push(
        `CISA: exploited vulnerabilities of ${name} added: ${added.map((v) => v.cve).join(", ")}`,
      );
  }
  return out;
}

async function main() {
  const pages = Object.fromEntries(
    await Promise.all(
      Object.entries(SOURCES).map(async ([name, url]) => [
        name,
        await get(url),
      ]),
    ),
  );
  const previous = JSON.parse(readFileSync(OUTPUT, "utf8"));
  let found = readPages(pages);
  let old = wentBack(previous, found);
  // Google serves an old copy of its list now and then.
  for (let again = 1; old.length && again <= 3; again++) {
    await new Promise((resolve) => setTimeout(resolve, again * 2000));
    for (const { source } of old)
      pages[source] = await get(SOURCES[source], again);
    found = readPages(pages);
    old = wentBack(previous, found);
  }
  if (process.argv.includes("--check")) {
    // An old page has no news, and does not hide those of the others.
    const told = [...news(previous, found), ...old.map((o) => o.told)];
    console.log(JSON.stringify(told));
    return;
  }
  if (old.length) throw new Error(old.map((o) => o.told).join("; "));
  const sha256 = (value) => createHash("sha256").update(value).digest("hex");
  const { kevVersion, ios, android, exploited } = found;
  const out = {
    checked: new Date().toISOString().slice(0, 10),
    sources: Object.fromEntries(
      Object.entries(SOURCES).map(([name, url]) => [
        name,
        { url, sha256: sha256(pages[name]) },
      ]),
    ),
    kevVersion,
    ios,
    android,
    exploited,
  };
  writeFileSync(OUTPUT, JSON.stringify(out, null, 2) + "\n");
  console.log(
    JSON.stringify({
      ios: ios.length,
      latestIos: ios.map((r) => r.version).slice(0, 3),
      latestPatch: android.latestPatch,
      exploited: {
        ios: exploited.ios.length,
        android: exploited.android.length,
      },
    }),
  );
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) await main();
