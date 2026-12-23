// @vitest-environment jsdom
import React from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { Report } from "./Report";
import { dictionaries } from "../shared/i18n/i18n";
import { productCopy } from "../shared/i18n/product";
import { reportCopy } from "../shared/i18n/report";
import { isReviewPoint } from "../core/findings";
import type { ScanReport } from "../core/report";
import {
  integrity,
  iphoneChecks,
  sysdiagnose,
  withoutDiagnostics,
} from "../core/coverage.fixture";

afterEach(cleanup);

const finding = (
  rule: string,
  category: string,
  evidence: string,
): ScanReport["findings"][number] => ({
  id: `id.${rule}`,
  category,
  source: "https://example.invalid",
  evidence,
  severity: "medium",
  confidence: rule.includes("heuristic") ? "low" : "medium",
  timestamp: null,
  rule,
  ruleVersion: "1",
  limitations: [],
  recommendation: "Review it.",
});
const report = (findings: ReturnType<typeof finding>[]) =>
  ({
    schemaVersion: 1,
    device: "android",
    startedAt: "2026-11-24T10:00:00Z",
    finishedAt: "2026-11-24T10:05:00Z",
    artifactsAnalyzed: 120,
    networkConnections: 8,
    ruleBundleVersion: "2026112501",
    cleanup: "completed",
    engines: [],
    checks: iphoneChecks("completed"),
    findings,
    limitations: [],
  }) as unknown as ScanReport;

it("classifies heuristics, including reports from older app versions", () => {
  expect(isReviewPoint(finding("mvt.heuristic.abc", "MVT x", ""))).toBe(true);
  expect(isReviewPoint(finding("enigm.heuristic.proxy", "x", ""))).toBe(true);
  expect(
    isReviewPoint(finding("mvt.0123456789abcdef01234567", "MVT x", "")),
  ).toBe(true);
  expect(
    isReviewPoint(
      finding("mvt.9a1b2c3d-0000-4000-a000-000000000000", "known", ""),
    ),
  ).toBe(false);
});

it("does not present review points as detections", () => {
  render(
    <Report
      report={report([
        finding(
          "mvt.heuristic.0123456789abcdef01234567",
          "MVT battery_daily",
          "Package downgraded",
        ),
        finding(
          "enigm.heuristic.sideloaded",
          "android_sideloaded_apps",
          "1 app(s) not installed from a known app store: com.example.tool",
        ),
      ])}
      t={dictionaries.en}
      language="en"
    />,
  );
  // No signed indicator matched: the verdict is clean, with the points listed apart.
  expect(
    screen.getByRole("heading", { level: 2, name: "No known spyware" }),
  ).toBeTruthy();
  expect(
    screen.getByRole("heading", { name: "Points to review" }),
  ).toBeTruthy();
  expect(screen.getAllByText("To review")).toHaveLength(2);
  expect(screen.getByText("Apps installed outside an app store")).toBeTruthy();
});

it("keeps signed-indicator matches as detections", () => {
  render(
    <Report
      report={report([
        finding(
          "mvt.9a1b2c3d-0000-4000-a000-000000000000",
          "known_appid_indicator",
          "installed app com.spy.app",
        ),
      ])}
      t={dictionaries.en}
      language="en"
    />,
  );
  expect(screen.getByText("Known surveillance app")).toBeTruthy();
  expect(
    screen.queryByRole("heading", { name: "Points to review" }),
  ).toBeNull();
});

it("offers the next phone next to the PDF in every language, and no promotion", () => {
  for (const [language, t] of Object.entries(dictionaries)) {
    const r = reportCopy[language as keyof typeof reportCopy];
    expect(r.scanAnother.length).toBeGreaterThan(3);
    const { unmount } = render(
      <Report
        report={report([])}
        language={language as keyof typeof reportCopy}
        t={t}
        onScanAnother={() => {}}
      />,
    );
    expect(screen.getByRole("button", { name: r.scanAnother })).toBeTruthy();
    // Deleting the report is what closing the app does; no separate button.
    expect(screen.getAllByRole("button").length).toBeLessThanOrEqual(3);
    expect(document.querySelector(".enigm-offer, .promo")).toBeNull();
    unmount();
  }
  // An imported file belongs to no app session: nothing to clear there.
  render(<Report report={report([])} t={dictionaries.en} />);
  expect(
    screen.queryByRole("button", { name: "Scan another phone" }),
  ).toBeNull();
});

it("lights at most the three most severe signs on the drawn phone", () => {
  const categories = [
    "known_domain_indicator",
    "known_appid_indicator",
    "known_ip_indicator",
    "known_sha256_indicator",
    "known_appid_indicator",
  ];
  const signs = (["low", "critical", "medium", "high", "high"] as const).map(
    (severity, i) => ({
      ...finding(
        `mvt.9a1b2c3d-0000-4000-a000-00000000000${i}`,
        categories[i],
        `evidence ${i}`,
      ),
      severity,
    }),
  );
  const { container } = render(
    <Report report={report(signs)} t={dictionaries.en} language="en" />,
  );
  // The critical one, then the two high ones; medium and low left out. Each
  // says in a word what it is about.
  const cells = [...container.querySelectorAll(".phone-hex-lit")];
  expect(cells.map((cell) => cell.getAttribute("class"))).toEqual([
    "phone-hex-lit sev-critical",
    "phone-hex-lit sev-high",
    "phone-hex-lit sev-high",
  ]);
  expect(
    cells.map((cell) => cell.querySelector("text.caption")?.textContent),
  ).toEqual(["App", "File", "App"]);
});

it("reminds to turn USB debugging off after an Android scan only", () => {
  render(<Report report={report([])} t={dictionaries.en} language="en" />);
  expect(screen.getByText(/turn off USB debugging/)).toBeTruthy();
  cleanup();
  render(
    <Report
      report={{ ...report([]), device: "ios" }}
      t={dictionaries.en}
      language="en"
    />,
  );
  expect(screen.queryByText(/turn off USB debugging/)).toBeNull();
});

it("names the ATT&CK techniques of a finding", () => {
  const spyware = {
    ...finding(
      "enigm.behavior.android_spyware_profile",
      "android_spyware_behavior",
      "com.x: no icon in the app launcher",
    ),
    techniques: ["T1628.001", "T1453"],
  };
  render(
    <Report report={report([spyware])} t={dictionaries.en} language="en" />,
  );
  expect(
    screen.getByText(
      "T1628.001 Suppress Application Icon · T1453 Abuse Accessibility Features",
    ),
  ).toBeTruthy();
  expect(screen.getByText("MITRE ATT&CK")).toBeTruthy();
});

it("tells traces of known spyware from signs found by Scan's own analysis", () => {
  const behaviour = finding(
    "enigm.behavior.android_spyware_profile",
    "android_spyware_behavior",
    "com.example.sync: no icon in the app launcher",
  );
  const known = finding(
    "mvt.9a1b2c3d-0000-4000-a000-000000000000",
    "stalkerware_app",
    "com.example.spy — mSpy (stalkerware)",
  );
  const { unmount } = render(
    <Report report={report([behaviour])} t={dictionaries.en} language="en" />,
  );
  expect(
    screen.getByRole("heading", {
      level: 2,
      name: "We found signs of spyware",
    }),
  ).toBeTruthy();
  unmount();
  render(
    <Report
      report={report([behaviour, known])}
      t={dictionaries.en}
      language="en"
    />,
  );
  expect(
    screen.getByRole("heading", {
      level: 2,
      name: "We found traces of known spyware",
    }),
  ).toBeTruthy();
});

it("says when the scan could not look at everything", () => {
  const c = productCopy.en;
  const show = (
    checks: [string, ScanReport["checks"][number]["status"]][],
    cleaned: ScanReport["cleanup"] = "completed",
  ) => {
    cleanup();
    const base = report([]);
    render(
      <Report
        report={{
          ...base,
          cleanup: cleaned,
          checks: [
            ...base.checks,
            ...checks.map(([id, status]) => ({
              id,
              name: id,
              status,
              detail: "",
            })),
          ],
        }}
        t={dictionaries.en}
        language="en"
      />,
    );
  };
  // Nothing to examine is not a gap.
  show([["mvt_Tombstones", "skipped"]]);
  expect(screen.getByText(c.noSignals)).toBeTruthy();
  expect(screen.queryByText(c.partial)).toBeNull();
  expect(screen.queryByText(c.leftover)).toBeNull();
  // Files that were there and were not read are one.
  show([["artifact_coverage", "skipped"]]);
  expect(screen.getByText(c.partial)).toBeTruthy();
  show([], "partial");
  expect(screen.getByText(c.leftover)).toBeTruthy();
});

it("never gives a clean verdict without forensic results", () => {
  for (const [language, t] of Object.entries(dictionaries)) {
    const c = productCopy[language as keyof typeof productCopy];
    const show = (checks: ScanReport["checks"]) => {
      cleanup();
      render(
        <Report
          report={{ ...report([]), device: "ios", checks }}
          t={t}
          language={language as keyof typeof productCopy}
        />,
      );
    };
    for (const state of ["failed", "skipped", "empty"] as const) {
      show(iphoneChecks(state));
      expect(screen.queryByText(c.noSignals)).toBeNull();
      expect(screen.getAllByText(c.insufficient).length).toBeGreaterThan(0);
      expect(screen.getByText(c.partial)).toBeTruthy();
    }
    // The rest of the scan worked: the verdict stands, and the gap is told.
    show([...iphoneChecks("completed"), integrity(true)]);
    expect(screen.getByText(c.noSignals)).toBeTruthy();
    expect(screen.getByText(c.partial)).toBeTruthy();
    for (const state of ["failed", "missing"] as const) {
      show([...iphoneChecks("completed"), ...sysdiagnose(state)]);
      expect(screen.getByText(c.noSignals)).toBeTruthy();
      expect(screen.getByText(c.partial)).toBeTruthy();
    }
    show(withoutDiagnostics());
    expect(screen.getByText(c.noSignals)).toBeTruthy();
    expect(screen.getByText(c.partial)).toBeTruthy();
    // The deep check was not asked for.
    show([...iphoneChecks("completed"), ...sysdiagnose("absent")]);
    expect(screen.getByText(c.noSignals)).toBeTruthy();
    expect(screen.queryByText(c.partial)).toBeNull();
  }
});
