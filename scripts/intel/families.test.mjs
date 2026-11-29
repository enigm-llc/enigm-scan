import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { topFamilies } from "./families.mjs";

it("the website's indicator figures are those of the shipped bundle", () => {
  const bundle = JSON.parse(
    readFileSync("src-tauri/resources/intelligence/bundle-v3.json", "utf8"),
  );
  const payload = JSON.parse(Buffer.from(bundle.payload, "base64"));
  const release = JSON.parse(readFileSync("intelligence/release.json", "utf8"));
  expect(release.version).toBe(payload.version);
  expect(release.rules).toBe(payload.rules.length);
  expect(release.families).toEqual(topFamilies(payload.rules));
});

it("groups stalkerware and leaves out what is not a family", () => {
  const rule = (published) => ({ published });
  expect(
    topFamilies([
      rule("date unavailable, mSpy (stalkerware)"),
      rule("2024-01-01, TheTruthSpy (stalkerware)"),
      rule("2024-01-01, Life360 (watchware)"),
      rule("2021-07-18, Pegasus"),
      rule("2023-01-01, MercenarySpywareCampaign"),
      rule("2023-01-01, Donot Team spyware"),
      rule("2023-01-01"),
    ]),
  ).toEqual([
    ["Stalkerware", 2],
    ["Donot Team", 1],
    ["Pegasus", 1],
  ]);
});

it("the rounded figure written in the README follows the shipped bundle", () => {
  const { rules } = JSON.parse(
    readFileSync("intelligence/release.json", "utf8"),
  );
  const rounded = (Math.floor(rules / 1000) * 1000).toLocaleString("en-US");
  const readme = readFileSync("README.md", "utf8").replace(/\s+/g, " ");
  expect(readme).toContain(`more than ${rounded} in all`);
  // The package README and the FAQ compute it themselves.
  const portable = readFileSync("scripts/engines/package-portable.py", "utf8");
  expect(portable).toContain("More than INDICATORS signed indicators");
  expect(portable).toContain("intelligence/release.json");
});
