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
