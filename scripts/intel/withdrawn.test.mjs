import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { normalizeValue } from "./normalize.mjs";
import { isWithdrawn, loadWithdrawn } from "./withdrawn.mjs";

const lower = (kind, value) => (value ? value.toLowerCase() : null);
const entry = (extra) => ({
  kind: "domain",
  value: "Example.COM",
  reason: "Belongs to an ordinary service now",
  date: "2026-12-10",
  reference: "https://github.com/enigm-llc/enigm-scan/pull/1",
  ...extra,
});
const list = (...withdrawn) => JSON.stringify({ withdrawn });

it("matches a withdrawn value however a source writes it", () => {
  const entries = loadWithdrawn(list(entry()), lower);
  expect(isWithdrawn(entries, { kind: "domain", value: "example.com" })).toBe(
    true,
  );
  expect(isWithdrawn(entries, { kind: "ip", value: "example.com" })).toBe(
    false,
  );
  expect(isWithdrawn(entries, { kind: "domain", value: "other.com" })).toBe(
    false,
  );
});

it("refuses an entry without reason, date or reference", () => {
  for (const missing of [
    { reason: "" },
    { date: "10 Dec" },
    { reference: "http://x" },
  ])
    expect(() => loadWithdrawn(list(entry(missing)), lower)).toThrow();
  expect(() => loadWithdrawn(list(entry(), entry()), lower)).toThrow(/twice/);
  expect(() => loadWithdrawn(list(entry({ value: "" })), lower)).toThrow(
    /invalid/,
  );
});

it("the compiler's normalization refuses an unknown kind", () => {
  expect(() =>
    loadWithdrawn(list(entry({ kind: "domian" })), normalizeValue),
  ).toThrow(/invalid/);
  const entries = loadWithdrawn(list(entry()), normalizeValue);
  expect(isWithdrawn(entries, { kind: "domain", value: "example.com" })).toBe(
    true,
  );
});

it("the shipped list is valid", () => {
  expect(() =>
    loadWithdrawn(
      readFileSync("intelligence/withdrawn.json", "utf8"),
      normalizeValue,
    ),
  ).not.toThrow();
});
