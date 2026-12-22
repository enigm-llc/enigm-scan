import type { ScanReport } from "./report";

type Check = ScanReport["checks"][number];

/**
 * How much of the phone a report speaks for.
 *
 * These checks are skipped only when nobody asked for them or there was
 * nothing to look at. Any other skipped check left out something that was
 * there, so a new one counts as a gap unless it is listed here.
 */
const NOTHING_LEFT_OUT = new Set([
  // Relations between findings: there were none to relate.
  "attack_sequence",
  "evidence_correlation",
  // How the engines ran, not what they read.
  "engine_isolation",
  // Not asked for.
  "android_background_upload",
  "android_network_snapshot",
  "network_pcap",
  // Only in a sysdiagnose, which the deep check creates.
  "ios_code_integrity",
  "ios_running_processes",
  "ios_shutdown_log",
  "ios_system_volume",
  "ios_unified_log",
]);
/** A module of MVT, named after its class: skipped when the phone does not
 *  have the app or the data it reads. */
const MODULE = /^mvt_[A-Z]/;

function isGap({ id, status }: Check) {
  if (status === "skipped")
    return !NOTHING_LEFT_OUT.has(id) && !MODULE.test(id);
  return status !== "completed";
}

/** Whether something that should have been checked was not. */
export function hasGaps(report: ScanReport) {
  return report.checks.some(isGap);
}

/**
 * Whether there is enough to say that nothing was found. The forensic engine
 * reads the messages, the browsing history and most of the rest, so the
 * report must hold the proof that it did: its own check, completed only when
 * modules read data of the phone and compared it. Without it the report
 * cannot speak for the phone, whatever else was checked.
 */
export function enoughToJudge(report: ScanReport) {
  return (
    report.checks.some(
      ({ id, status }) =>
        id === "mvt_artifact_analysis" && status === "completed",
    ) &&
    (report.artifactsAnalyzed > 0 || report.networkConnections > 0)
  );
}
