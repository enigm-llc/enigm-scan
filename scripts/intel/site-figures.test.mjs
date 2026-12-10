import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import {
  SITE_FILES,
  readContent,
  replaceTotal,
  writtenTotal,
} from "./site-figures.mjs";

const release = JSON.parse(readFileSync("intelligence/release.json", "utf8"));

it("the website states the figures of the signed release", () => {
  const content = readContent(readFileSync("site/web/content.js", "utf8"));
  expect(content.total).toBe(release.rules);
  expect(content.families).toEqual(release.families);
  for (const file of SITE_FILES) {
    const text = readFileSync(file, "utf8");
    expect(
      text.match(writtenTotal(release.rules))?.length ?? 0,
      file,
    ).toBeGreaterThan(0);
  }
  expect(readFileSync("src/demo/main.tsx", "utf8")).toContain(
    `rules: ${release.rules},`,
  );
});

it("keeps each language's thousands separator", () => {
  expect(replaceTotal("con 12.461 indicadores", 12461, 12465)).toBe(
    "con 12.465 indicadores",
  );
  expect(replaceTotal("with 12,461 signed", 12461, 13002)).toBe(
    "with 13,002 signed",
  );
  expect(replaceTotal("avec 12 461 indicateurs", 12461, 12470)).toBe(
    "avec 12 470 indicateurs",
  );
  expect(replaceTotal('"total": 12461,', 12461, 12470)).toBe('"total": 12470,');
});

it("does not touch other numbers", () => {
  expect(replaceTotal("112.461 and 12.4610 and 1.12461", 12461, 12470)).toBe(
    "112.461 and 12.4610 and 1.12461",
  );
});
