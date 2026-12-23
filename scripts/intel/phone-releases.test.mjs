import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { phoneReleases } from "./phone-releases.mjs";

const DATA = "intelligence/platform-updates.json";
const NETWORK = ["--import", "./scripts/intel/phone-releases.fixture.mjs"];

it("tells a new release while another page never arrives", () => {
  const before = readFileSync(DATA);
  expect(phoneReleases(NETWORK)).toEqual([
    "Apple: iOS 99.1, of 2099-01-02, is not in the last release",
    "Not read: https://source.android.com/docs/security/bulletin/asb-overview: no answer in time",
  ]);
  // It only reads: a release is prepared and signed by a person.
  expect(readFileSync(DATA).equals(before)).toBe(true);
});

it("says so when the script itself breaks", () => {
  expect(phoneReleases(["--import", "./scripts/intel/none.mjs"])).toEqual([
    expect.stringMatching(
      /^Phone releases: could not be checked \(.*none\.mjs/,
    ),
  ]);
});
