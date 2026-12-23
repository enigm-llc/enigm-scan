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
/** The most one page may take in all its tries. The pages are read at the same
 *  time, so this is also the most the script waits for them. */
export const BUDGET = 90_000;
const TRY = 30_000;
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

/** A page, whole, within `limit` milliseconds. Asked `again`, with an address no
 *  cache has seen. */
async function get(url, again, limit) {
  const address = new URL(url);
  if (again) address.searchParams.set("again", Date.now());
  const load = async () => {
    const response = await fetch(address, {
      headers: { "user-agent": "enigm-scan-platform-updates" },
      redirect: "follow",
      signal: AbortSignal.timeout(limit),
    });
    return [response, response.ok ? await response.text() : ""];
  };
  const [response, text] = await load().catch((error) => {
    const late = error.name === "TimeoutError";
    throw new Error(late ? "no answer in time" : "the connection failed");
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  if (text.length > 16 * 1024 * 1024) throw new Error("too large");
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

const newest = (days) => days.sort((a, b) => a.localeCompare(b)).at(-1) ?? "";

/** What each page says, as platform-updates.json keeps it, and the latest
 *  date in it. A page that does not parse throws. */
export const READERS = {
  // "iOS 26.7.3 and iPadOS 26.7.3", with or without security content.
  apple: {
    read(page) {
      const ios = [];
      for (const [name, , date] of rows(page)) {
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
      if (ios.length < 20) throw new Error("the list did not parse");
      return { ios: [...new Map(ios.map((r) => [r.version, r])).values()] };
    },
    latest: ({ ios }) => newest((ios ?? []).map((r) => r.date)),
  },
  // The newest bulletin's patch levels ("2026-11-01 2026-11-05").
  android: {
    read(page) {
      const levels = rows(page).flatMap(
        ([, , , cell]) => (cell ?? "").match(/\d{4}-\d{2}-\d{2}/g) ?? [],
      );
      if (!levels.length) throw new Error("the list did not parse");
      return { android: { latestPatch: newest(levels) } };
    },
    latest: ({ android }) => android?.latestPatch ?? "",
  },
  kev: {
    read(page) {
      const kev = JSON.parse(page);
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
        list.sort((a, b) =>
          (a.added + a.cve).localeCompare(b.added + b.cve, "en"),
        );
      return { kevVersion: String(kev.catalogVersion ?? ""), exploited };
    },
    latest: ({ kevVersion }) => kevVersion ?? "",
  },
};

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

/**
 * One page: `{ page, found }`, or `{ failed }` with the reason. Asked up to
 * four times within BUDGET, because Google serves an old copy of its list now and then. An
 * old copy, or one cut short, must not move the dates back: the app would then
 * call an out-of-date phone up to date.
 */
export async function readSource(name, previous, load = get, pause = 2000) {
  const { read, latest } = READERS[name];
  const end = Date.now() + BUDGET;
  let failed = "no time left to read it";
  for (let again = 0; again < 4; again++) {
    if (Date.now() + again * pause >= end) break;
    if (again)
      await new Promise((resolve) => setTimeout(resolve, again * pause));
    try {
      const limit = Math.min(TRY, end - Date.now());
      const page = await load(SOURCES[name], again, limit);
      const found = read(page);
      const [now, before] = [latest(found), latest(previous)];
      if (now >= before) return { page, found };
      failed = `an old copy, of ${now}, when ${before} is already recorded`;
    } catch (error) {
      failed = error.message;
    }
  }
  return { failed };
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
  const previous = JSON.parse(readFileSync(OUTPUT, "utf8"));
  const names = Object.keys(SOURCES);
  const results = await Promise.all(
    names.map((name) => readSource(name, previous)),
  );
  const failed = [];
  // A page that failed has no news, and does not hide those of the others.
  let found = previous;
  for (const [i, result] of results.entries())
    if (result.found) found = { ...found, ...result.found };
    else failed.push(`${SOURCES[names[i]]}: ${result.failed}`);
  if (process.argv.includes("--check")) {
    const unread = failed.map((why) => `Not read: ${why}`);
    console.log(JSON.stringify([...news(previous, found), ...unread]));
    return;
  }
  if (failed.length) throw new Error(failed.join("; "));
  const sha256 = (value) => createHash("sha256").update(value).digest("hex");
  const { kevVersion, ios, android, exploited } = found;
  const out = {
    checked: new Date().toISOString().slice(0, 10),
    sources: Object.fromEntries(
      names.map((name, i) => [
        name,
        { url: SOURCES[name], sha256: sha256(results[i].page) },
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
