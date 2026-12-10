// Writes the figures of the signed release (intelligence/release.json) into
// the website and the demo screen, which state them as text: the total in
// the landing page data, the step and image text in every language and the
// demo's analysis screen, and the families shown in the landing page.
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

/** Every way a total is written in the site: 12465, 12.465, 12,465, 12 465. */
export function writtenTotal(total) {
  const digits = String(total);
  if (digits.length <= 3)
    return new RegExp(`(?<![\\d.,])${digits}(?![\\d])`, "g");
  const head = digits.slice(0, -3);
  const tail = digits.slice(-3);
  return new RegExp(
    `(?<![\\d.,])${head}([.,\\u00a0\\u202f ]?)${tail}(?![\\d])`,
    "g",
  );
}

/** Replaces `from` by `to` keeping each occurrence's thousands separator. */
export function replaceTotal(text, from, to) {
  const digits = String(to);
  const head = digits.slice(0, -3);
  const tail = digits.slice(-3);
  return text.replace(writtenTotal(from), (_, separator = "") =>
    digits.length <= 3 ? digits : `${head}${separator}${tail}`,
  );
}

function main() {
  const release = JSON.parse(readFileSync("intelligence/release.json", "utf8"));
  const contentPath = "site/web/content.js";
  const contentText = readFileSync(contentPath, "utf8");
  const content = readContent(contentText);
  const previous = content.total;
  const families = JSON.stringify(release.families, null, 1).replace(
    /\n/g,
    "\n ",
  );
  const updated = contentText
    .replace(/"total": \d+/, `"total": ${release.rules}`)
    .replace(/"families": \[[\s\S]*?\n \]/, `"families": ${families}`);
  writeFileSync(contentPath, updated);
  if (previous !== release.rules) {
    for (const file of SITE_FILES)
      writeFileSync(
        file,
        replaceTotal(readFileSync(file, "utf8"), previous, release.rules),
      );
    const demo = "src/demo/main.tsx";
    writeFileSync(
      demo,
      readFileSync(demo, "utf8").replace(
        /rules: \d+,/,
        `rules: ${release.rules},`,
      ),
    );
  }
  console.log(JSON.stringify({ from: previous, to: release.rules }));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();
