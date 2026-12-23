import type { ScanReport } from "./report";

type Checks = ScanReport["checks"];
type State = "completed" | "empty" | "skipped" | "failed";

/** For the tests: the checks of an iPhone scan whose forensic modules all
 *  ended in one state, as the app writes them. The rest of the scan worked. */
export function iphoneChecks(modules: State): Checks {
  const names = ["Manifest", "SMS", "SafariHistory", "Datausage"];
  const status = modules === "empty" ? "completed" : modules;
  const matching =
    modules === "failed" || modules === "skipped" ? "skipped" : "completed";
  const enough = modules === "completed";
  const count = (state: boolean) => (state ? names.length : 0);
  return [
    {
      id: "local_indicators",
      name: "local_indicators",
      status: "completed",
      detail: "4182 files read; 2380441600 bytes examined.",
    },
    {
      id: "ios_crash_reports",
      name: "ios_crash_reports",
      status: "completed",
      detail: "12 crash reports checked.",
    },
    ...names.map((name) => ({
      id: `mvt_${name}`,
      name: `mvt_${name}`,
      status,
      detail: `Extraction: ${modules}; indicator matching: ${matching}. Completion means the module returned; it does not imply every device artifact was accessible.`,
    })),
    {
      id: "mvt_artifact_analysis",
      name: "mvt_artifact_analysis",
      status: enough ? "completed" : "failed",
      detail: `MVT modules that read data of this phone and compared it with known indicators: ${count(enough)}; with nothing to read or compare: ${count(modules === "empty" || modules === "skipped")}; failed: ${count(modules === "failed")}.${enough ? "" : " Too little was read to say that nothing was found."}`,
    },
  ];
}

/** The deep check of an iPhone whose sysdiagnose lacked part of what it
 *  reads, or that was not asked for. */
export const integrity = (made: boolean): Checks[number] => ({
  id: "ios_code_integrity",
  name: "ios_code_integrity",
  status: made ? "failed" : "skipped",
  detail: made
    ? "410 running processes checked: their code signature, which process started each one, the code 0 of them were running and the 0 libraries they had loaded. 0 sign(s) of code that is neither Apple's nor an installed app's. This sysdiagnose did not say: the code they were running."
    : "This check reads the sysdiagnose, which the deep check creates; this scan did not include it.",
});

/** What an iPhone scan says of its sysdiagnose: the phone has none and nobody
 *  asked for one, the phone could not be read, or the one asked for is not
 *  there. */
export function sysdiagnose(state: "absent" | "failed" | "missing"): Checks {
  const status = state === "absent" ? "skipped" : "failed";
  const shutdown = {
    absent:
      "The phone has no sysdiagnose, which holds the shutdown log of past reboots.",
    failed:
      "The sysdiagnose could not be read over USB. The shutdown log was not analysed.",
    missing:
      "The sysdiagnose asked for in this scan was not found on the phone. Scan again with the deep check to include it.",
  }[state];
  const others =
    state === "absent"
      ? integrity(false).detail
      : "The sysdiagnose this check reads could not be read.";
  return [
    ["ios_shutdown_log", shutdown],
    ["ios_running_processes", others],
    ["ios_code_integrity", others],
    ["ios_system_volume", others],
    ["ios_unified_log", others],
  ].map(([id, detail]) => ({ id, name: id, status, detail }));
}

/** An iPhone scan whose backup was read whole and whose diagnostics were not:
 *  the folder was not there, or was not one the app accepts. */
export const withoutDiagnostics = (): Checks => [
  ...iphoneChecks("completed").filter(({ id }) => id !== "ios_crash_reports"),
  {
    id: "ios_crash_reports",
    name: "ios_crash_reports",
    status: "failed",
    detail: "Crash reports could not be read over USB.",
  },
  ...sysdiagnose("failed"),
];
