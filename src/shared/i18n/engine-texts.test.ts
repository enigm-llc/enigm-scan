import { expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { checkDetail, evidenceText, nativeText } from "./native";

/** Every sentence the engines can write into a report (findings, review
 *  points, limits and check details), read from their source. */
function engineSentences() {
  const out: { where: string; text: string; ids: string[] }[] = [];
  const checks = new Set<string>();
  for (const dir of ["agent/core/src", "agent/runtime/src", "src-tauri/src"]) {
    for (const name of readdirSync(dir).filter((f) => f.endsWith(".rs"))) {
      const full = readFileSync(join(dir, name), "utf8");
      const source = full.split("#[cfg(test)]")[0];
      for (const m of source.matchAll(/\.check\(\s*"([a-z0-9_]+)"/g))
        checks.add(m[1]);
      for (const m of source.matchAll(/"((?:[^"\\]|\\.){25,})"/g)) {
        const text = m[1].replace(/\\"/g, '"');
        if (!/^[A-Z]/.test(text) || text.split(" ").length < 5) continue;
        // The start-up notice is written in every language by the app itself;
        // the bare start of the indicator limitation never stands alone.
        if (
          /^(O )?Enigm Scan /.test(text) ||
          text.startsWith("Published indicator, without")
        )
          continue;
        if (
          /\\n|dumpsys|grep|settings get|pm list|ls -|find \/|cat |--|http/.test(
            text,
          )
        )
          continue;
        const line = source.slice(0, m.index).split("\n").length;
        // The check a detail belongs to: the check ID written just before it.
        const at = m.index ?? 0;
        const around = source.slice(
          Math.max(0, at - 400),
          at + text.length + 600,
        );
        const ids = [...around.matchAll(/"([a-z0-9_]+)"/g)].map((x) => x[1]);
        out.push({ where: `${dir}/${name}:${line}`, text, ids });
      }
    }
  }
  return { out, checks: [...checks] };
}

const LANGUAGES = ["es", "fr", "de", "it", "pt"] as const;

it("every sentence the engines write is translated into every language", () => {
  const sentences = engineSentences();
  const out = sentences.out;
  // Some checks have one fixed sentence and translate any detail into it:
  // only checks that leave unknown text alone can say whether a text is known.
  const probe = "zzz qqq www eee rrr";
  const checks = sentences.checks.filter((id) =>
    LANGUAGES.every((l) => checkDetail(id, probe, l) === probe),
  );
  expect(out.length).toBeGreaterThan(50);
  const missing: string[] = [];
  for (const language of LANGUAGES) {
    for (const { where, text, ids } of out) {
      // A placeholder is a number, except a reason given in words.
      const sample = text
        .replace("{why}", "the capture could not start")
        .replace(/\{[^}]*\}/g, "3");
      const own = ids.filter((id) => sentences.checks.includes(id));
      const translated =
        nativeText(sample, language) !== sample ||
        evidenceText(sample, language) !== sample ||
        own.some((id) => checkDetail(id, sample, language) !== sample) ||
        checks.some((id) => checkDetail(id, sample, language) !== sample);
      if (!translated)
        missing.push(`${language} ${where}: ${text.slice(0, 90)}`);
    }
  }
  expect(missing).toEqual([]);
});
