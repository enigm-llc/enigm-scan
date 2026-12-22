import { expect, it } from "vitest";
import { evidenceText } from "./native";

/** What the pinned MVT writes, as the report carries it: the message, the
 *  spyware's name and how often it was seen. */
const FROM = 'from "Default collection"';
const MESSAGES = [
  `Found a known suspicious URL https://c2.example/a matching indicator "https://c2.example/a" ${FROM}`,
  `Maybe found a known suspicious domain https://c2.example/a matching indicator "c2.example" ${FROM}`,
  `Found a known suspicious domain https://c2.example/a matching indicator "c2.example" ${FROM}`,
  `Found a known suspicious domain https://c2.example/a shortened as https://bit.ly/x matching indicator "c2.example" ${FROM}`,
  `Found a sub-domain with a suspicious top level https://a.c2.example matching indicator "c2.example" ${FROM}`,
  `Found a sub-domain with suspicious top level https://a.c2.example shortened as https://bit.ly/x matching indicator "c2.example" ${FROM}`,
  `Found a known suspicious process name "bh" matching indicators ${FROM}`,
  `Found a truncated known suspicious process name "roleaccountd" matching indicators ${FROM}`,
  `Found a known suspicious email address "a@b.example" matching indicators ${FROM}`,
  `Found a known suspicious file name "x.plist" matching indicators ${FROM}`,
  `Found a known suspicious file path "/private/var/tmp/x" matching indicators form "Default collection"`,
  `Found known suspicious process name mentioned in file at path "/private/var/x" matching indicators ${FROM}`,
  `Found a known suspicious profile ID "ABC-1" matching indicators ${FROM}`,
  `Found a known suspicious file with hash "ab12" matching indicators ${FROM}`,
  `Found a known suspicious app certfificate with hash "ab12" matching indicators ${FROM}`,
  `Found a known suspicious app with ID "com.spy.app" matching indicators ${FROM}`,
  `Found a known suspicious Android property "persist.x.y" matching indicators ${FROM}`,
  `Found mention of domain "c2.example" in a backup file with path: Library/WebKit/c2.example/x`,
  `Found mention of a known malicious process "bh" in shutdown.log`,
  `Found a known malicious domain in LocationD entry com.spy.app`,
  `Found a suspicious file path in LocationD entry /private/var/x`,
  `Found an installed package related to rooting/jailbreaking: "com.topjohnwu.magisk"`,
  `Found a non-system package installed via adb or another method: "com.x.y"`,
  `Found a package installed via a browser (installer="com.android.chrome"): "com.x.y"`,
  `Found root binary "su" at path "/system/xbin/su"`,
  `Found suspicious "global" setting "package_verifier_enable = 0" (disabled Google Play Protect)`,
  `Security package "com.x" disabled on the phone`,
  `System OTA update package "com.x" disabled on the phone`,
  `Risky package 'com.x' had 'RECORD_AUDIO' permission set to 'access' at 2026-12-01T10:00:00Z`,
  `Missing process 12. Previous process at "2026-12-01T10:00:00Z" (mediaserverd)`,
  `Found manipulated process entry 12. Entry on 2026-12-01T10:00:00Z`,
  `Found manipulated process entry 12/`,
  `Could not find the binary associated with the process with name bh`,
  `Could not find the binary associated with the process with name abcdefghijklmnop (However, the process name might have been truncated in the database)`,
  `Found process entry with empty 'proc_name': 12 at 2026-12-01T10:00:00Z`,
  `Found an invalid trusted ADB host key: x@y`,
];
/** Words only the original English has. */
const ENGLISH =
  /\b(Found|Maybe|known|suspicious|matching|indicators?|from|shortened|disabled|installed|related|permission|Missing|Entry|Could|setting|trusted|collection|seen)\b/;

it("shows MVT's messages in the reader's language", () => {
  for (const language of ["es", "fr", "de", "it", "pt"] as const)
    for (const message of MESSAGES) {
      const shown = evidenceText(
        `${message} — Pegasus; seen 3 more time(s)`,
        language,
      );
      expect(shown, `${language}: ${shown}`).not.toMatch(ENGLISH);
      expect(shown).toContain("Pegasus");
    }
});

it("keeps what matched and leaves out where MVT read it from", () => {
  for (const language of ["en", "es"] as const) {
    const shown = evidenceText(MESSAGES[2], language);
    expect(shown).toContain("https://c2.example/a");
    expect(shown).not.toContain("Default collection");
  }
  expect(evidenceText(MESSAGES[2], "es")).toBe(
    "Dirección de spyware conocida: https://c2.example/a (coincide con c2.example)",
  );
});
