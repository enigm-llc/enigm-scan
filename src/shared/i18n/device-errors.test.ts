import { expect, it } from "vitest";
import { deviceErrorCode } from "./device-errors";
it("never exposes arbitrary paths or subprocess output", () => {
  expect(
    deviceErrorCode(new Error("/Users/private/backup: secret output")),
  ).toBe("device_detection_failed");
  expect(deviceErrorCode("consent_required")).toBe("consent_required");
  expect(deviceErrorCode(new TypeError("Failed to fetch"))).toBe(
    "device_detection_failed",
  );
});
