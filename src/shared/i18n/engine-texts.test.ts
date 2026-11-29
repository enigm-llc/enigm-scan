import { expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { checkDetail, evidenceText, nativeText } from "./native";

/** Every sentence the engines can write into a report (findings, review
 *  points, limits and check details), read from their source. */
function engineSentences() {
  const out: { where: string; text: string }[] = [];
  const checks = new Set<string>();
  for (const dir of ["agent/core/src", "agent/runtime/src"]) {
    for (const name of readdirSync(dir).filter((f) => f.endsWith(".rs"))) {
      const full = readFileSync(join(dir, name), "utf8");
      const source = full.split("#[cfg(test)]")[0];
      for (const m of source.matchAll(/\.check\(\s*"([a-z0-9_]+)"/g))
        checks.add(m[1]);
      for (const m of source.matchAll(/"((?:[^"\\]|\\.){25,})"/g)) {
        const text = m[1].replace(/\\"/g, '"');
        if (!/^[A-Z]/.test(text) || text.split(" ").length < 5) continue;
        if (
          /\\n|dumpsys|grep|settings get|pm list|ls -|find \/|cat |--|http/.test(
            text,
          )
        )
          continue;
        const line = source.slice(0, m.index).split("\n").length;
        out.push({ where: `${dir}/${name}:${line}`, text });
      }
    }
  }
  return { out, checks: [...checks] };
}

it("every sentence the engines write has a Spanish translation", () => {
  const { out, checks } = engineSentences();
  expect(out.length).toBeGreaterThan(50);
  const missing = out
    .filter(({ text }) => {
      const sample = text.replace(/\{[^}]*\}/g, "3");
      const translated =
        nativeText(sample, "es") !== sample ||
        evidenceText(sample, "es") !== sample ||
        checks.some((id) => checkDetail(id, sample, "es") !== sample);
      return !translated;
    })
    .map(({ where, text }) => `${where}: ${text.slice(0, 100)}`);
  expect(missing).toEqual([]);
});
