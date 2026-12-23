import { expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { enoughToJudge, hasGaps } from "./coverage";
import {
  integrity,
  iphoneChecks,
  sysdiagnose,
  withoutDiagnostics,
} from "./coverage.fixture";
import type { ScanReport } from "./report";

type Checks = ScanReport["checks"];
const report = (checks: Checks, artifactsAnalyzed = 4182) =>
  ({ checks, artifactsAnalyzed, networkConnections: 0 }) as ScanReport;
const check = (
  id: string,
  status: Checks[number]["status"],
): Checks[number] => ({ id, name: id, status, detail: "x" });

it("needs proof that the forensic engine read the phone", () => {
  expect(enoughToJudge(report(iphoneChecks("completed")))).toBe(true);
  expect(hasGaps(report(iphoneChecks("completed")))).toBe(false);
  // Everything else worked, and it is not enough.
  for (const state of ["failed", "skipped", "empty"] as const) {
    expect(enoughToJudge(report(iphoneChecks(state))), state).toBe(false);
    expect(hasGaps(report(iphoneChecks(state))), state).toBe(true);
  }
  // Nor is its silence, nor a scan of nothing.
  const silent = iphoneChecks("completed").filter(
    ({ id }) => id !== "mvt_artifact_analysis",
  );
  expect(enoughToJudge(report(silent))).toBe(false);
  expect(enoughToJudge(report(iphoneChecks("completed"), 0))).toBe(false);
});

it("tells a partial scan from one that says nothing", () => {
  const partial = [
    ...iphoneChecks("completed"),
    check("mvt_Whatsapp", "failed"),
  ];
  for (const checks of [partial, withoutDiagnostics()]) {
    expect(enoughToJudge(report(checks))).toBe(true);
    expect(hasGaps(report(checks))).toBe(true);
  }
});

it("tells what was left out from what was not there", () => {
  const gap = (...checks: Checks) =>
    hasGaps(report([...iphoneChecks("completed"), ...checks]));
  expect(gap(integrity(false))).toBe(false);
  expect(gap(integrity(true))).toBe(true);
  expect(gap(...sysdiagnose("absent"))).toBe(false);
  expect(gap(...sysdiagnose("failed"))).toBe(true);
  expect(gap(...sysdiagnose("missing"))).toBe(true);
  expect(gap(check("mvt_Whatsapp", "skipped"))).toBe(false);
  expect(gap(check("network_pcap", "skipped"))).toBe(false);
  for (const id of [
    "artifact_coverage",
    "android_app_certificates",
    "android_bugreport_addresses",
    "android_running_processes",
    "mvt_alert_limit",
    // Not known here: told rather than hidden.
    "a_check_added_later",
  ])
    expect(gap(check(id, "skipped")), id).toBe(true);
});

it("names checks that exist", () => {
  const engine = ["agent/core/src", "agent/runtime/src", "src-tauri/src"]
    .flatMap((dir) =>
      readdirSync(dir)
        .filter((name) => name.endsWith(".rs"))
        .map((name) => readFileSync(`${dir}/${name}`, "utf8")),
    )
    .join("\n");
  const listed = /NOTHING_LEFT_OUT = new Set\(\[([\s\S]*?)\]\)/.exec(
    readFileSync("src/core/coverage.ts", "utf8"),
  );
  const ids = [...listed![1].matchAll(/"([a-z_]+)"/g)].map(([, id]) => id);
  expect(ids.length).toBeGreaterThan(5);
  for (const id of [...ids, "mvt_artifact_analysis"])
    expect(engine).toContain(`"${id}"`);
});
