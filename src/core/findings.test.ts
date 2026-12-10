import { expect, test } from "vitest";
import {
  detectionKind,
  groupFindings,
  isReviewPoint,
  splitFindings,
  verdictText,
} from "./findings";
import { findingLabel } from "../shared/i18n/findings";

const finding = (rule: string, category: string) => ({
  id: rule.replace(/[^a-zA-Z0-9_.:-]/g, "") || "id",
  category,
  source: "https://github.com/enigm-llc/enigm-scan",
  evidence: "evidence",
  severity: "medium" as const,
  confidence: "medium" as const,
  timestamp: null,
  rule,
  ruleVersion: "1",
  limitations: ["limit"],
  recommendation: "review",
});

test("behavioural spyware detections count as detections, monitoring apps and link or profile heuristics are review points", () => {
  const { detections, reviews } = splitFindings([
    finding(
      "enigm.behavior.android_spyware_profile",
      "android_spyware_behavior",
    ),
    finding(
      "mvt.6b8844fe-9a8d-4b32-9746-20113a3a8010",
      "known_appid_indicator",
    ),
    finding(
      "watchware.002fb55f-20b5-4643-b130-4db5bf1036a7",
      "known_monitoring_app",
    ),
    finding("enigm.heuristic.suspicious_link", "suspicious_link"),
    finding(
      "enigm.heuristic.ios_configuration_profile",
      "ios_configuration_profile",
    ),
    finding(
      "enigm.heuristic.android_system_integrity",
      "android_system_integrity",
    ),
    finding(
      "enigm.behavior.ios_process_unusual_location",
      "ios_unusual_process",
    ),
    finding(
      "enigm.heuristic.ios_message_parser_crashes",
      "ios_message_parser_crashes",
    ),
  ]);
  expect(detections.map((f) => f.category)).toEqual([
    "android_spyware_behavior",
    "known_appid_indicator",
    "ios_unusual_process",
  ]);
  expect(reviews).toHaveLength(5);
  // An MVT alert matching a watchware rule keeps the rule ID: still a review.
  expect(isReviewPoint(finding("watchware.x", "MVT packages"))).toBe(true);
});

test("spyware domains and addresses published years ago are review points, recent ones and exact traces detections", () => {
  const rule = "mvt.0027bdf5-8824-4221-95b1-4f0609944b13";
  expect(isReviewPoint(finding(rule, "historical_domain_indicator"))).toBe(
    true,
  );
  expect(isReviewPoint(finding(rule, "historical_indicator"))).toBe(true);
  expect(isReviewPoint(finding(rule, "known_domain_indicator"))).toBe(false);
  expect(isReviewPoint(finding(rule, "known_sha256_indicator"))).toBe(false);
  expect(
    isReviewPoint(
      finding(
        "enigm.behavior.android_repackaged_app",
        "android_repackaged_app",
      ),
    ),
  ).toBe(false);
});

test("new categories have readable names in every language", () => {
  for (const category of [
    "known_monitoring_app",
    "historical_domain_indicator",
    "historical_ip_indicator",
    "historical_indicator",
    "android_repackaged_app",
    "known_appcertsha1_indicator",
    "known_androidproperty_indicator",
    "android_spyware_behavior",
    "android_surveillance_capabilities",
    "android_system_integrity",
    "suspicious_link",
    "ios_configuration_profile",
    "ios_unusual_process",
    "ios_unrecognised_process",
    "ios_message_parser_crashes",
  ])
    for (const language of ["es", "en", "fr", "de", "it", "pt"] as const)
      expect(findingLabel(category, language)).not.toBe(category);
  expect(findingLabel("android_spyware_behavior", "es")).toBe(
    "App con comportamiento de spyware",
  );
});

test("findings about the same app are shown together, led by the strongest", () => {
  const about = (
    rule: string,
    category: string,
    subject: string | undefined,
    severity: "low" | "medium" | "high" = "medium",
  ) => ({
    ...finding(rule, category),
    id: `${rule}.${category}`,
    subject,
    severity,
  });
  const { detections, reviews } = groupFindings([
    about(
      "enigm.heuristic.background_upload",
      "android_background_upload",
      "app com.spy",
      "low",
    ),
    about("mvt.aa", "known_appid_indicator", "app com.spy", "medium"),
    about(
      "enigm.behavior.android_spyware_profile",
      "android_spyware_behavior",
      "app com.spy",
      "high",
    ),
    about("enigm.heuristic.sideloaded", "android_sideloaded_apps", undefined),
    about(
      "enigm.heuristic.background_upload",
      "android_background_upload",
      "app com.other",
      "low",
    ),
  ]);
  expect(detections).toHaveLength(1);
  expect(detections[0].lead.category).toBe("android_spyware_behavior");
  expect(detections[0].related.map((f) => f.category)).toEqual([
    "known_appid_indicator",
    "android_background_upload",
  ]);
  // Review points of other apps, and those without a subject, stay apart.
  expect(reviews.map((g) => g.lead.category)).toEqual([
    "android_sideloaded_apps",
    "android_background_upload",
  ]);
});

test("only a signed indicator makes the verdict known spyware", () => {
  const copy = {
    knownTraces: "known",
    spywareSigns: "signs",
    insufficient: "insufficient",
    noSignals: "none",
  };
  const verdict = (...rules: string[]) =>
    verdictText(
      rules.map((rule) => finding(rule, "c")),
      true,
      copy,
    );
  expect(detectionKind([finding("enigm.behavior.x", "c")])).toBe("behaviour");
  expect(
    detectionKind([finding("mvt.9a1b2c3d-0000-4000-a000-000000000000", "c")]),
  ).toBe("known");
  // Any other source is a sign, never a claim of known spyware.
  expect(verdict("synthetic-rule")).toBe("signs");
  expect(verdict("enigm.behavior.x")).toBe("signs");
  expect(
    verdict("enigm.behavior.x", "mvt.9a1b2c3d-0000-4000-a000-000000000000"),
  ).toBe("known");
  // Review points alone never change the verdict.
  expect(verdict("enigm.heuristic.proxy")).toBe("none");
  expect(verdictText([], false, copy)).toBe("insufficient");
});
