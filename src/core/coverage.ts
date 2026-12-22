import type { ScanReport } from "./report";

/**
 * How much of the phone a report speaks for. Most skipped checks had nothing
 * to examine (an app the phone does not have, an option not chosen). These
 * were cut short instead: something was there and was not looked at.
 */
const CUT_SHORT = new Set([
  "artifact_coverage",
  "evidence_snapshot",
  "finding_limit",
  "network_findings_limit",
  "ios_diagnostics_finding_limit",
  "mvt_alert_limit",
  "android_bugreport_addresses",
  "android_app_hashes",
  "android_hidden_apps",
]);

/** Whether something that should have been checked was not. */
export function hasGaps(report: ScanReport) {
  return report.checks.some(
    ({ id, status }) =>
      status === "failed" ||
      status === "unsupported" ||
      (status === "skipped" && CUT_SHORT.has(id)),
  );
}

/**
 * Whether there is enough to say that nothing was found. The forensic engine
 * reads the messages, the browsing history and most of the rest: without it
 * the report cannot speak for the phone, whatever else was checked.
 */
export function enoughToJudge(report: ScanReport) {
  return (
    report.checks.some((check) => check.status === "completed") &&
    (report.artifactsAnalyzed > 0 || report.networkConnections > 0) &&
    !report.checks.some(
      ({ id, status }) =>
        id === "mvt_artifact_analysis" && status !== "completed",
    )
  );
}
