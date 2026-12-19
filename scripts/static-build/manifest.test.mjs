import { afterEach, expect, test } from "vitest";
import { createHash } from "node:crypto";
import { linkSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { compare, evidence, manifest } from "./manifest.mjs";

const folders = [];
function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "static-evidence-"));
  folders.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true });
});

test("matches the sorted sha256sum format and includes nested files", () => {
  const dir = fixture();
  mkdirSync(join(dir, "web"));
  writeFileSync(join(dir, "web/a"), "a");
  writeFileSync(join(dir, "_headers"), "");
  const hash = (s) => createHash("sha256").update(s).digest("hex");
  const text = hash("") + "  ./_headers\n" + hash("a") + "  ./web/a\n";
  expect(manifest(dir)).toEqual({ text, count: 2, sha256: hash(text) });
  writeFileSync(join(dir, "web/a"), "b");
  const changed = manifest(dir).sha256;
  expect(changed).not.toBe(hash(text));
  renameSync(join(dir, "web/a"), join(dir, "web/b"));
  expect(manifest(dir).sha256).not.toBe(changed);
});

test("rejects empty or incomplete trees", () => {
  const dir = fixture();
  expect(() => manifest(dir)).toThrow();
  writeFileSync(join(dir, "a"), "");
  expect(() => manifest(dir, ["index.html"])).toThrow();
});

test.each(["symlink", "hardlink", "ambiguous", "unsupported"])("rejects %s", (kind) => {
  const dir = fixture();
  const a = join(dir, "a");
  writeFileSync(a, "data");
  if (kind === "symlink") symlinkSync(a, join(dir, "b"));
  if (kind === "hardlink") linkSync(a, join(dir, "b"));
  if (kind === "ambiguous") writeFileSync(join(dir, "A"), "another");
  if (kind === "unsupported") writeFileSync(join(dir, "bad path"), "");
  expect(() => manifest(dir)).toThrow();
});

const expected = { repo: "example/project", target: "test", commit: "a".repeat(40),
  run: "123", attempt: "1", build: "12345678-1234-1234-1234-123456789abc" };
const gh = { GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: expected.repo, GITHUB_SHA: expected.commit,
  GITHUB_RUN_ID: expected.run, GITHUB_RUN_ATTEMPT: expected.attempt };
const cf = { WORKERS_CI: "1", WORKERS_CI_COMMIT_SHA: expected.commit, WORKERS_CI_BUILD_UUID: expected.build };
function log(env, files = { count: 2, sha256: "b".repeat(64) }) {
  return "timestamp STATIC_BUILD_V1 " + JSON.stringify(evidence(env, expected.repo, expected.target, files));
}
test("a match only proves consistency", () => {
  expect(compare(log(gh), log(cf), expected)).toBe("MATCH_ONLY");
  expect(() => compare(log(gh), log({}), expected)).toThrow();
  expect(() => compare(log(gh), "", expected)).toThrow();
  expect(() => compare(log(gh), log(cf) + "\n" + log(cf), expected)).toThrow();
  expect(() => compare(log(gh), log(cf, { count: 2, sha256: "c".repeat(64) }), expected)).toThrow();
});
test.each(Object.keys(expected))("rejects a changed %s", (field) => {
  expect(() => compare(log(gh), log(cf), { ...expected, [field]: "changed" })).toThrow();
});
test("rejects incomplete or conflicting provider identities", () => {
  expect(() => log({ ...gh, ...cf })).toThrow();
  expect(() => log({ ...cf, WORKERS_CI_COMMIT_SHA: "" })).toThrow();
  expect(() => log({ ...gh, GITHUB_RUN_ID: "" })).toThrow();
});
