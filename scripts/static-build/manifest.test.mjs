import { afterEach, expect, test } from "vitest";
import { createHash } from "node:crypto";
import { readdirSync, linkSync, mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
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

test.each(["symlink", "hardlink", "unsupported"])("rejects %s", (kind) => {
  const dir = fixture();
  const a = join(dir, "a");
  writeFileSync(a, "data");
  if (kind === "symlink") symlinkSync(a, join(dir, "b"));
  if (kind === "hardlink") linkSync(a, join(dir, "b"));
  if (kind === "unsupported") writeFileSync(join(dir, "bad path"), "");
  expect(() => manifest(dir)).toThrow();
});

test("rejects distinct paths with matching lowercase names", () => {
  const dir = fixture();
  writeFileSync(join(dir, "a"), "data");
  const other = join(dir, "A");
  writeFileSync(other, "another");
  if (readdirSync(dir).length === 1) {
    expect(manifest(dir).count).toBe(1);
  } else {
    expect(() => manifest(dir)).toThrow();
  }
});

const expected = { repo: "example/project", target: "test", commit: "a".repeat(40),
  run: "123", attempt: "1", build: "12345678-1234-1234-1234-123456789abc" };
const gh = { GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: expected.repo, GITHUB_SHA: expected.commit,
  GITHUB_RUN_ID: expected.run, GITHUB_RUN_ATTEMPT: expected.attempt };
const cf = { WORKERS_CI: "1", WORKERS_CI_COMMIT_SHA: expected.commit, WORKERS_CI_BUILD_UUID: expected.build };
function log(env, files = { count: 2, sha256: "b".repeat(64) }) {
  return "timestamp STATIC_BUILD_V2 " + JSON.stringify(evidence(env, expected.repo, expected.target, files));
}
test("a match only proves consistency", () => {
  expect(compare(log(gh), log(cf), expected)).toBe("MATCH_ONLY");
  expect(() => compare(log(gh), log({}), expected)).toThrow();
  expect(() => compare(log(gh), "", expected)).toThrow();
  expect(() => compare(log(gh), log(cf) + "\n" + log(cf), expected)).toThrow();
  expect(() => compare(log(gh), log(cf, { count: 2, sha256: "c".repeat(64) }), expected)).toThrow();
});
test.each([
  ["repo", "other/project"], ["target", "second"], ["commit", "b".repeat(40)],
  ["run", "124"], ["attempt", "2"], ["build", "87654321-1234-1234-1234-123456789abc"],
])("rejects a changed %s", (field, value) => {
  expect(() => compare(log(gh), log(cf), { ...expected, [field]: value })).toThrow("Build evidence mismatch");
});
test("keeps raw environment values out of the record", () => {
  for (const env of [gh, cf]) {
    const row = log({ ...env, UNRELATED: "unrelated-value" });
    for (const value of [expected.repo, expected.commit, expected.build, "unrelated-value"]) {
      expect(row).not.toContain(value);
    }
    expect(Object.keys(JSON.parse(row.slice(row.indexOf("{"))))).toEqual(["schema", "count", "sha256", "binding"]);
  }
});
test("rejects incomplete or conflicting provider identities", () => {
  expect(() => log({ ...gh, ...cf })).toThrow();
  expect(() => log({ ...cf, WORKERS_CI_COMMIT_SHA: "" })).toThrow();
  expect(() => log({ ...gh, GITHUB_RUN_ID: "" })).toThrow();
});

test("rejects foreign repositories and legacy or mixed records", () => {
  expect(() => log({ ...gh, GITHUB_REPOSITORY: "other/fork" })).toThrow("Invalid Actions identity");
  const old = log(gh).replace("STATIC_BUILD_V2", "STATIC_BUILD_V1");
  expect(() => compare(old, log(cf), expected)).toThrow();
  expect(() => compare(old + " " + log(gh), log(cf), expected)).toThrow();
  expect(() => compare(old + "\n" + log(gh), log(cf), expected)).toThrow();
  expect(JSON.parse(log(gh).split("STATIC_BUILD_V2 ")[1]).schema).toBe(2);
});
