import { expect, it } from "vitest";
import { agentDictionaries } from "./agent";
import { productCopy } from "./product";
import { flowCopy } from "./flow";
import { deviceErrorCopy } from "./device-errors";
import { dictionaries, type Language } from "./i18n";

/**
 * Every message the app shows at the top of its window (Scanner, Report).
 * Each fits on one line of the message bar in every language: measured in
 * a wide system font, 100 characters stay under its 670 px of text.
 */
const TOP = {
  agent: [
    "deviceLocked",
    "deviceDisconnected",
    "androidDisconnected",
    "deviceNotTrusted",
    "deviceTrustDenied",
    "devicePasscodeTimeout",
    "deviceCancelled",
    "backupError",
    "failNotAuthorized",
    "failAdbExpired",
    "failCopy",
    "failBusy",
    "failAppleUsb",
    "failIphoneMissing",
    "failIosStart",
    "failAdbStart",
    "enginesMissing",
    "error",
    "androidAllowTimeout",
    "capError",
  ],
  product: ["backupPasswordNeeded", "diskSpaceNeeded"],
  flow: ["deepFailed", "notFoundMessage", "pdfSaved"],
  device: ["consent", "permission", "adbBusy", "exclusive", "failed"],
  site: ["exportError"],
} as const;

it("keeps every message at the top of the window to one line in every language", () => {
  const languages = Object.keys(dictionaries) as Language[];
  for (const language of languages) {
    const sources: Record<keyof typeof TOP, Record<string, unknown>> = {
      agent: agentDictionaries[language],
      product: productCopy[language],
      flow: flowCopy[language],
      device: deviceErrorCopy[language],
      site: dictionaries[language],
    };
    for (const [source, keys] of Object.entries(TOP))
      for (const key of keys) {
        const text = sources[source as keyof typeof TOP][key];
        expect(typeof text, `${language} ${key}`).toBe("string");
        expect(
          (text as string).length,
          `${language} ${key}: ${text}`,
        ).toBeLessThanOrEqual(100);
      }
  }
});
