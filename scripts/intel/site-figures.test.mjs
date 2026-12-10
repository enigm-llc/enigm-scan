import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import {
  SITE_FILES,
  readContent,
  replaceTotal,
  statedTotals,
} from "./site-figures.mjs";

const release = JSON.parse(readFileSync("intelligence/release.json", "utf8"));

it("the website states the figures of the signed release", () => {
  const content = readContent(readFileSync("site/web/content.js", "utf8"));
  expect(content.total).toBe(release.rules);
  expect(content.families).toEqual(release.families);
  // Every count in every language, keys and translations alike: the exact
  // total, or the FAQ's figure rounded down to the thousand.
  const allowed = [release.rules, Math.floor(release.rules / 1000) * 1000];
  for (const file of ["site/web/content.js", ...SITE_FILES]) {
    const stated = statedTotals(readFileSync(file, "utf8"));
    expect(stated.length, file).toBeGreaterThan(0);
    for (const figure of stated) expect(allowed, file).toContain(figure);
  }
  expect(readFileSync("src/demo/main.tsx", "utf8")).toContain(
    `rules: ${release.rules},`,
  );
});

it("finds a stale figure in a translation", () => {
  const stale =
    '"La app busca spyware con 12.465 indicadores firmados": "The app looks for spyware with 12,461 signed indicators"';
  expect(statedTotals(stale)).toEqual([12465, 12461]);
  expect(statedTotals("L’app cherche avec 12 461 indicateurs")).toEqual([
    12461,
  ]);
  expect(
    statedTotals("Die App sucht mit 12.461 signierten Indikatoren"),
  ).toEqual([12461]);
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
