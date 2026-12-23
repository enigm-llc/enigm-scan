// Writes the figures of the signed release (intelligence/release.json) into
// the website and the demo screen, which state them as text: the total in
// the landing page data, the step and image text in every language and the
// demo's analysis screen, the rounded figure of the FAQ, and the families
// shown in the landing page.
//
//   node scripts/intel/site-figures.mjs
//
// Run it after signing a release; site-figures.test.mjs fails while they
// differ.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const SITE_FILES = [
  "site/web/app.js",
  "site/i18n/en.json",
  "site/i18n/de.json",
  "site/i18n/fr.json",
  "site/i18n/it.json",
  "site/i18n/pt.json",
];

/** The landing page data: `window.SCAN = {...};` read as JSON. */
export function readContent(text) {
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  return JSON.parse(text.slice(start, end + 1));
}

// A figure of four to six digits, with or without a thousands separator:
// 12465, 12.465, 12,465, 12 465 (also with no-break spaces).
const FIGURE = /(?<![\d.,])(\d{1,3})([.,   ]?)(\d{3})(?![\d.,]?\d)/g;
// A figure followed, in the same sentence, by the word for indicator in one
// of the site's languages.
const COUNTED =
  /(?<![\d.,])(\d{1,3})[.,   ]?(\d{3})(?=[^"\n.;:]{0,30}?(?:indica|indika))/gi;

// "More than" in the site's languages: the figure after it is the total
// rounded down to the thousand (the FAQ), every other figure is exact.
const MORE_THAN = /(?:más de|more than|über|plus de|oltre|mais de)\s$/i;

/**
 * Replaces the figure `from` by `to`, keeping each one's separator. With
 * `rounded`, only figures after "more than" change; without it, only the
 * others, so the two kinds stay apart even when a total is a round number.
 */
export function replaceTotal(text, from, to, { rounded = false } = {}) {
  const target = String(to);
  return text.replace(FIGURE, (match, head, separator, tail, offset) => {
    const before = text.slice(Math.max(0, offset - 12), offset);
    if (`${head}${tail}` !== String(from) || MORE_THAN.test(before) !== rounded)
      return match;
    return `${target.slice(0, -3)}${separator}${target.slice(-3)}`;
  });
}

/** Every indicator count a text states, as a number. */
export function statedTotals(text) {
  return [...text.matchAll(COUNTED)].map(([, head, tail]) =>
    Number(`${head}${tail}`),
  );
}

function main() {
  const release = JSON.parse(readFileSync("intelligence/release.json", "utf8"));
  const contentPath = "site/web/content.js";
  const contentText = readFileSync(contentPath, "utf8");
  const previous = readContent(contentText).total;
  const families = JSON.stringify(release.families, null, 1).replaceAll(
    "\n",
    "\n ",
  );
  const updated = contentText
    .replace(/"total": \d+/, `"total": ${release.rules}`)
    .replace(/"families": \[[\s\S]*?\n \]/, `"families": ${families}`);
  writeFileSync(contentPath, updated);
  if (previous !== release.rules) {
    // The FAQ states the total rounded down to the thousand ("more than
    // 12,000"); the step and image text state it exactly.
    const rounded = (n) => Math.floor(n / 1000) * 1000;
    for (const file of [contentPath, ...SITE_FILES]) {
      let text = readFileSync(file, "utf8");
      if (file !== contentPath)
        text = replaceTotal(text, previous, release.rules);
      text = replaceTotal(text, rounded(previous), rounded(release.rules), {
        rounded: true,
      });
      writeFileSync(file, text);
    }
  }
  // The demo names the release too, which changes even when its total does not.
  const demo = "src/demo/main.tsx";
  writeFileSync(
    demo,
    readFileSync(demo, "utf8")
      .replace(/rules: \d+,/, `rules: ${release.rules},`)
      .replace(/ruleVersion: \d+,/, `ruleVersion: ${release.version},`)
      .replace(
        /ruleBundleVersion: "\d+"/,
        `ruleBundleVersion: "${release.version}"`,
      ),
  );
  console.log(JSON.stringify({ from: previous, to: release.rules }));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();
