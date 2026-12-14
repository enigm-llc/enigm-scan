// @vitest-environment node
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

// The download service refuses an installer without a verified upload
// version, so the manifest and the versions file must agree before deploy.
it("every published installer has a verified upload version in production", () => {
  const manifest = JSON.parse(readFileSync("releases/manifest.json", "utf8"));
  const versions = JSON.parse(readFileSync("releases/r2-versions.json", "utf8"));
  const missing = manifest.files
    .filter((file: { published: boolean }) => file.published)
    .map((file: { key: string }) => file.key)
    .filter((key: string) => typeof versions.production[key] !== "string");
  expect(missing).toEqual([]);
});
