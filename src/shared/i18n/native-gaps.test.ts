import { expect, it } from "vitest";
import { checkDetail, evidenceText, nativeText } from "./native";

const OTHERS = ["es", "fr", "de", "it", "pt"] as const;

it("says in every language what a check could not read", () => {
  const links =
    "3 links in messages, no browser visits available and 2 configuration profiles were checked for domains impersonating trusted brands, look-alike letters, bare IP links, links to dynamic DNS names or tunnels, and profiles able to intercept traffic or manage the phone. 0 suspicious domain(s); 1 profile(s) for review. A link that looks legitimate can still be malicious.";
  for (const language of OTHERS) {
    const whole = checkDetail(
      "enigm_link_and_profile_analysis",
      `${links} Could not be read: Safari history, configuration profiles.`,
      language,
    );
    const plain = checkDetail(
      "enigm_link_and_profile_analysis",
      links,
      language,
    );
    expect(whole.startsWith(plain)).toBe(true);
    expect(whole.slice(plain.length)).not.toMatch(/Could|read|profiles\./);
    expect(whole.slice(plain.length)).toContain("Safari");
  }
  expect(
    checkDetail(
      "ios_code_integrity",
      "410 running processes checked: their code signature, which process started each one, the code 0 of them were running and the 0 libraries they had loaded. 0 sign(s) of code that is neither Apple's nor an installed app's. This sysdiagnose did not say: the code they were running.",
      "es",
    ),
  ).toMatch(/Este sysdiagnose no decía: el código que ejecutaban\.$/);
});

it("says in every language how many reports were lost", () => {
  const crashes =
    "12 crash report(s) read over USB (180 other diagnostic reports). Crashed process names and paths were checked against signed indicators and for unusual locations; 0 executable(s) ran from folders where code never runs. The phone keeps crash reports for a limited time.";
  for (const language of ["en", ...OTHERS] as const) {
    const plain = checkDetail("ios_crash_reports", crashes, language);
    const lost = (n: number) =>
      checkDetail(
        "ios_crash_reports",
        `${crashes} ${n} more could not be copied or read.`,
        language,
      );
    expect(plain).toMatch(/^12 /);
    expect(lost(34).startsWith(plain)).toBe(true);
    expect(lost(34).slice(plain.length)).toMatch(/ 34 /);
    expect(lost(1).slice(plain.length)).not.toMatch(/\d|\{/);
    if (language !== "en") expect(lost(34)).not.toContain("more could");
  }
});

it("translates each sentence of a check by itself", () => {
  const read =
    "812 text files of the bug report compared with known spyware domains and addresses.";
  const gaps = [
    " 1 files could not be read to the end.",
    " The report's list of files is damaged or cut short: any file after that point was not read.",
    " There were too many matches: only part of them is included.",
  ];
  const forensic =
    "MVT modules that read data of this phone and compared it with known indicators: 0; with nothing to read or compare: 4; failed: 21.";
  const little = " Too little was read to say that nothing was found.";
  for (const language of OTHERS) {
    const say = (detail: string) =>
      checkDetail("android_bugreport_addresses", detail, language);
    const parts = [read, ...gaps].map((sentence) => say(sentence.trim()));
    expect(new Set(parts).size).toBe(4);
    expect(say(read + gaps.join(""))).toBe(parts.join(" "));
    expect(say(read + gaps[1])).toBe(`${parts[0]} ${parts[2]}`);
    expect(parts.join(" ")).not.toMatch(/ files | read|matches/);
    const whole = checkDetail(
      "mvt_artifact_analysis",
      forensic + little,
      language,
    );
    expect(whole).toMatch(/: 0\. .*: 4\. .*: 21\. /);
    expect(whole).not.toMatch(/modules that|Too little|nothing/);
  }
  expect(checkDetail("mvt_artifact_analysis", "mvt_failed", "es")).toBe(
    "No se pudo completar.",
  );
});

it("names the place of an indicator in the reader's language", () => {
  for (const language of OTHERS)
    for (const evidence of [
      "bug report: FS/data/log.txt: c2.example — Spy (stalkerware)",
      "shutdown.log, process delaying a reboot on 2024-11-19T07:06:00Z: roleaccountd — Pegasus",
      "shutdown.log, process delaying a reboot: roleaccountd — Pegasus",
      "process running when the sysdiagnose was created on 2026-11-18T11:06:40Z: bh — Pegasus",
      "crash report bh-2026.ips: bh — Pegasus",
      "diagnostic report bh.cpu_resource.ips: bh — Pegasus",
    ])
      expect(evidenceText(evidence, language)).not.toMatch(
        /process |running|delaying|reboot|report|created/,
      );
  expect(
    evidenceText(
      "com.media.sync: installed by com.player.update, an app that did not come from an app store either; no icon in the app launcher",
      "es",
    ),
  ).toBe(
    "com.media.sync: instalada por com.player.update, una app que tampoco viene de una tienda; sin icono en el menú de apps",
  );
});

it("gives the publication day and the spyware's name apart", () => {
  // `Nov` in a name is not a month.
  const limitation = (published: string) =>
    nativeText(
      `Published indicator: ${published}. Historical infrastructure may have changed ownership. A match alone does not prove infection.`,
      "es",
    );
  expect(limitation("2024-12-13, NoviSpy")).toContain(
    "13 de diciembre de 2024 (NoviSpy)",
  );
  expect(limitation("2024-12-13")).toContain("el 13 de diciembre de 2024.");
});
