import { expect, it } from "vitest";
import { buildPdf, pdfText } from "./pdf";
import { drawn } from "./pdf.fixture";
import { dictionaries } from "../shared/i18n/i18n";
import {
  integrity,
  iphoneChecks,
  sysdiagnose,
  withoutDiagnostics,
} from "./coverage.fixture";
import type { ScanReport } from "./report";

it("paginates long reports and preserves coverage, provenance and the final finding", async () => {
  const report: ScanReport = {
    schemaVersion: 1,
    device: "android",
    startedAt: "2026-10-25T10:00:00Z",
    finishedAt: "2026-10-25T10:01:00Z",
    artifactsAnalyzed: 1,
    networkConnections: 0,
    ruleBundleVersion: "synthetic",
    cleanup: "partial",
    engines: [{ name: "Synthetic engine", version: "1" }],
    limitations: ["SYNTHETIC COVERAGE LIMIT"],
    checks: [
      {
        id: "test",
        name: "Test module",
        status: "completed",
        detail: "Synthetic fixture only",
      },
    ],
    findings: Array.from({ length: 60 }, (_, i) => ({
      id: `fixture-${i}`,
      category: "Synthetic indicator",
      source: "https://example.invalid/source",
      evidence: `${"Synthetic evidence ".repeat(40)}END-${i + 1}`,
      severity: "medium",
      confidence: "low",
      timestamp: null,
      rule: "synthetic-rule",
      ruleVersion: "1",
      limitations: ["This is test data"],
      recommendation: "Review test fixture",
    })),
  };
  const pdf = await buildPdf(report, dictionaries.en, "SYNTHETIC ORIGIN");
  const output = drawn(pdf);
  const font = pdf.getFont().metadata as unknown as {
    cmap: { unicode: { codeMap: Record<number, number> } };
  };
  const encoded = (text: string) =>
    Array.from(text, (c) =>
      font.cmap.unicode.codeMap[c.codePointAt(0)!]
        .toString(16)
        .padStart(4, "0"),
    ).join("");
  expect(pdf.output().startsWith("%PDF-")).toBe(true);
  expect(pdf.getNumberOfPages()).toBeGreaterThan(10);
  for (const text of [
    "SYNTHETIC ORIGIN",
    "SYNTHETIC COVERAGE LIMIT",
    "END-60",
    "example.invalid/source",
  ])
    expect(output).toContain(encoded(text));
  expect(output).toContain(
    encoded(`${pdf.getNumberOfPages()} / ${pdf.getNumberOfPages()}`),
  );
});

it("preserves European, Greek and Cyrillic text and exposes unsupported or hidden code points", () => {
  expect(
    pdfText("España · français · ação · Prüfung · più · Ελληνικά · Русский"),
  ).toBe("España · français · ação · Prüfung · più · Ελληνικά · Русский");
  expect(pdfText("文件 😀\u202Ehidden\u0000\nline")).toBe(
    "[U+6587][U+4EF6] [U+1F600][U+202E]hidden[U+0000]\nline",
  );
});

const detection = (rule: string) => ({
  id: rule,
  category: "stalkerware_app",
  source: "https://example.invalid/source",
  evidence: "com.example.app",
  severity: "high" as const,
  confidence: "medium" as const,
  timestamp: null,
  rule,
  ruleVersion: "1",
  limitations: [],
  recommendation: "Review it",
});
const report = (
  rule: string | undefined,
  checks: ScanReport["checks"],
): ScanReport => ({
  schemaVersion: 1,
  device: "android",
  startedAt: "2026-12-10T10:00:00Z",
  finishedAt: "2026-12-10T10:20:00Z",
  artifactsAnalyzed: 10,
  networkConnections: 0,
  ruleBundleVersion: "synthetic",
  cleanup: "completed",
  engines: [],
  limitations: [],
  checks,
  findings: rule ? [detection(rule)] : [],
});
/** Tells whether the PDF of a report draws a text. */
const text = async (
  rule: string | undefined,
  language: "en" | "fr",
  checks = iphoneChecks("completed"),
) => {
  const pdf = await buildPdf(
    report(rule, checks),
    dictionaries[language],
    "",
    language,
  );
  const font = pdf.getFont().metadata as unknown as {
    cmap: { unicode: { codeMap: Record<number, number> } };
  };
  const output = drawn(pdf);
  return (value: string) =>
    output.includes(
      Array.from(value, (c) =>
        font.cmap.unicode.codeMap[c.codePointAt(0)!]
          .toString(16)
          .padStart(4, "0"),
      ).join(""),
    );
};

it("names the verdict by the source of the detections and wraps long ones", async () => {
  const signed = "mvt.9a1b2c3d-0000-4000-a000-000000000000";
  expect((await text(signed, "en"))("We found traces of known spyware")).toBe(
    true,
  );
  const own = await text("enigm.behavior.android_spyware_profile", "en");
  expect(own("We found signs of spyware")).toBe(true);
  expect(own("known spyware")).toBe(false);
  // Too long for one line in French: both halves are drawn.
  const french = await text(signed, "fr");
  expect(french("Nous avons trouvé")).toBe(true);
  expect(french("espion connu")).toBe(true);
  expect(
    french("Nous avons trouvé des traces d’un logiciel espion connu"),
  ).toBe(false);
});

it("says that nothing was found only with forensic results", async () => {
  const PARTIAL = "Some checks couldn’t be run.";
  const whole = await text(undefined, "en");
  expect(whole("No known spyware")).toBe(true);
  expect(whole(PARTIAL)).toBe(false);
  for (const state of ["failed", "skipped", "empty"] as const) {
    const without = await text(undefined, "en", iphoneChecks(state));
    expect(without("No known spyware"), state).toBe(false);
    expect(without("Not enough data to conclude"), state).toBe(true);
    expect(without(PARTIAL), state).toBe(true);
  }
  for (const [gap, told] of [
    [[integrity(true)], true],
    [sysdiagnose("failed"), true],
    [sysdiagnose("missing"), true],
    [sysdiagnose("absent"), false],
  ] as const) {
    const cut = await text(undefined, "en", [
      ...iphoneChecks("completed"),
      ...gap,
    ]);
    expect(cut("No known spyware")).toBe(true);
    expect(cut(PARTIAL)).toBe(told);
  }
  const unread = await text(undefined, "en", withoutDiagnostics());
  expect(unread("No known spyware")).toBe(true);
  expect(unread(PARTIAL)).toBe(true);
});
