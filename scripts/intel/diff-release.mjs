// What a change to the indicator sources does to the signed bundle: the
// rules a release prepared from this tree adds and removes compared with the
// bundle the app ships, by kind and by family, with the values themselves.
// Nothing is signed. CI writes it into the summary of every pull request
// that touches the indicators (.github/workflows/intelligence-diff.yml).
//
//   node scripts/build-intelligence.mjs --prepare --version=N --popular=top-1m.csv
//   node scripts/intel/diff-release.mjs BASE_BUNDLE .release/payload-v3.json
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const MAX_LISTED = 60;

/** Rules of a signed bundle file or of an unsigned payload. */
export function readRules(text) {
  const parsed = JSON.parse(text);
  const payload =
    typeof parsed.payload === "string"
      ? JSON.parse(Buffer.from(parsed.payload, "base64").toString("utf8"))
      : parsed;
  return { version: payload.version, rules: payload.rules };
}

const keyOf = (rule) => `${rule.kind}\u0000${rule.value}`;
const familyOf = (rule) =>
  rule.published.split(", ").slice(1).join(", ") || "—";

function countBy(rules, pick) {
  const counts = new Map();
  for (const rule of rules)
    counts.set(pick(rule), (counts.get(pick(rule)) ?? 0) + 1);
  return [...counts].sort(
    (a, b) => b[1] - a[1] || (a[0] > b[0]) - (a[0] < b[0]),
  );
}

/** Added, removed and re-attributed rules between two rule lists. */
export function diffRules(before, after) {
  const old = new Map(before.map((r) => [keyOf(r), r]));
  const now = new Map(after.map((r) => [keyOf(r), r]));
  const added = after.filter((r) => !old.has(keyOf(r)));
  const removed = before.filter((r) => !now.has(keyOf(r)));
  const changed = after.filter((r) => {
    const previous = old.get(keyOf(r));
    return (
      previous &&
      (previous.published !== r.published ||
        previous.source !== r.source ||
        previous.id.split(".")[0] !== r.id.split(".")[0])
    );
  });
  return { added, removed, changed };
}

const cell = (text) =>
  String(text)
    .replaceAll("|", String.raw`\|`)
    .replaceAll("\n", " ");

function table(title, rows, header) {
  if (!rows.length) return "";
  const lines = rows.map((row) => `| ${row.map(cell).join(" | ")} |`);
  return `\n**${title}**\n\n| ${header.join(" | ")} |\n|${header.map(() => "---").join("|")}|\n${lines.join("\n")}\n`;
}

function listed(title, rules) {
  if (!rules.length) return "";
  const shown = rules
    .slice(0, MAX_LISTED)
    .map((r) => [r.kind, r.value, familyOf(r), r.source]);
  const more =
    rules.length > MAX_LISTED
      ? `\n…and ${rules.length - MAX_LISTED} more.\n`
      : "";
  return table(title, shown, ["Kind", "Value", "Family", "Source"]) + more;
}

/** The pull request summary, in Markdown. */
export function report(base, prepared) {
  const { added, removed, changed } = diffRules(base.rules, prepared.rules);
  const head = `### Indicators: ${base.rules.length} → ${prepared.rules.length} (${added.length} added, ${removed.length} removed, ${changed.length} re-attributed)\n\nCompared with the bundle the app ships (release ${base.version}). Nothing is signed here; this is what a release prepared from this branch would contain.\n`;
  if (!added.length && !removed.length && !changed.length)
    return `${head}\nNo indicator changes.\n`;
  return [
    head,
    table(
      "Added by kind",
      countBy(added, (r) => r.kind),
      ["Kind", "Rules"],
    ),
    table("Added by family", countBy(added, familyOf).slice(0, 15), [
      "Family",
      "Rules",
    ]),
    table("Removed by family", countBy(removed, familyOf).slice(0, 15), [
      "Family",
      "Rules",
    ]),
    listed("Added", added),
    listed("Removed", removed),
    listed("Re-attributed (family, date, source or class changed)", changed),
  ].join("");
}

function main() {
  const [basePath, preparedPath] = process.argv.slice(2);
  if (!basePath || !preparedPath)
    throw new Error("Usage: diff-release.mjs BASE_BUNDLE PREPARED_PAYLOAD");
  const base = readRules(readFileSync(basePath, "utf8"));
  const prepared = readRules(readFileSync(preparedPath, "utf8"));
  process.stdout.write(report(base, prepared));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main();
