import { expect, it } from "vitest";
import { diffRules, readRules, report } from "./diff-release.mjs";

const rule = (value, extra = {}) => ({
  id: `mvt.${value}`,
  kind: "domain",
  value,
  source: "https://example.org/report",
  published: "2026-10-15, Candiru",
  ...extra,
});

it("finds added, removed and re-attributed rules", () => {
  const before = [rule("a.com"), rule("b.com"), rule("c.com")];
  const after = [
    rule("a.com"),
    rule("c.com", { published: "2026-10-15, Pegasus" }),
    rule("d.com"),
  ];
  const { added, removed, changed } = diffRules(before, after);
  expect(added.map((r) => r.value)).toEqual(["d.com"]);
  expect(removed.map((r) => r.value)).toEqual(["b.com"]);
  expect(changed.map((r) => r.value)).toEqual(["c.com"]);
});

it("a rule that becomes a monitoring app counts as re-attributed", () => {
  const { changed } = diffRules(
    [rule("a.com")],
    [rule("a.com", { id: "watchware.a.com" })],
  );
  expect(changed).toHaveLength(1);
});

it("reads a signed bundle and an unsigned payload alike", () => {
  const payload = { version: 7, rules: [rule("a.com")] };
  const signed = JSON.stringify({
    payload: Buffer.from(JSON.stringify(payload)).toString("base64"),
    signature: "",
  });
  expect(readRules(signed)).toEqual(readRules(JSON.stringify(payload)));
});

it("says so when nothing changes and escapes table cells", () => {
  const base = { version: 1, rules: [rule("a.com")] };
  expect(report(base, base)).toContain("No indicator changes.");
  const text = report(base, {
    version: 2,
    rules: [rule("a.com"), rule("b.com", { published: "2026-01-01, A|B" })],
  });
  expect(text).toContain("1 added");
  expect(text).toContain("A\\|B");
});
