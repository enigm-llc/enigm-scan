// Portable Node 22 implementation. Only the adapter knows the product and output root.
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");

export function manifest(root, required = []) {
  const paths = [];
  function walk(dir, prefix) {
    if (!lstatSync(dir).isDirectory()) throw new Error("Expected a real directory");
    for (const name of readdirSync(dir)) {
      if (!/^[A-Za-z0-9._-]+$/.test(name)) throw new Error("Unsupported asset path");
      const file = join(dir, name);
      const stat = lstatSync(file);
      if (stat.isDirectory()) walk(file, prefix + name + "/");
      else if (stat.isFile() && stat.nlink === 1) paths.push(prefix + name);
      else throw new Error("Linked or special asset");
    }
  }
  walk(root, "");
  const names = new Set(paths.map((p) => p.toLowerCase()));
  if (!paths.length || names.size !== paths.length || required.some((p) => !paths.includes(p))) {
    throw new Error("Empty, ambiguous or incomplete output");
  }
  const lines = paths.toSorted((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))).map((p) => hash(readFileSync(join(root, p))) + "  ./" + p + "\n");
  const text = lines.join("");
  return { text, count: paths.length, sha256: hash(text) };
}

function githubIdentity(env, repo) {
  const positive = (v) => typeof v === "string" && /^[1-9]\d*$/.test(v);
  if (!positive(env.GITHUB_RUN_ID) || !positive(env.GITHUB_RUN_ATTEMPT) ||
      !repo || env.GITHUB_REPOSITORY !== repo || !/^[0-9a-f]{40}$/.test(env.GITHUB_SHA ?? "")) {
    throw new Error("Invalid Actions identity");
  }
  return ["github", repo, env.GITHUB_SHA, env.GITHUB_RUN_ID, env.GITHUB_RUN_ATTEMPT];
}

function workersIdentity(env, repo) {
  if (!/^[0-9a-f]{40}$/.test(env.WORKERS_CI_COMMIT_SHA ?? "")) throw new Error("Invalid commit");
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(env.WORKERS_CI_BUILD_UUID ?? "")) {
    throw new Error("Invalid build UUID");
  }
  return ["workers", repo, env.WORKERS_CI_COMMIT_SHA, env.WORKERS_CI_BUILD_UUID];
}

export function evidence(env, repo, target, files) {
  const cf = env.WORKERS_CI === "1";
  const gh = env.GITHUB_ACTIONS === "true";
  if (cf && gh) throw new Error("Ambiguous build origin");
  let identity = ["local", repo];
  if (cf) identity = workersIdentity(env, repo);
  if (gh) identity = githubIdentity(env, repo);
  const { count, sha256 } = files;
  const binding = hash(JSON.stringify(["static-build-v2", target, identity, count, sha256]));
  return { schema: 2, count, sha256, binding };
}

// The collector must authenticate both logs and supply independent run identities.
export function compare(githubLog, workersLog, expected) {
  function one(log) {
    const markers = [...log.matchAll(/STATIC_BUILD_V\d+ /g)];
    if (markers.length !== 1 || markers[0][0] !== "STATIC_BUILD_V2 ") {
      throw new Error("Expected one v2 build record");
    }
    const offset = markers[0].index + markers[0][0].length;
    return log.slice(offset).split(/\r?\n/, 1)[0];
  }
  const github = one(githubLog);
  const workers = one(workersLog);
  const { count, sha256 } = JSON.parse(github);
  const { repo, target, commit, run, attempt, build } = expected;
  if (!repo || !target || !Number.isSafeInteger(count) || count < 1 ||
      typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) throw new Error("Invalid manifest");
  const gh = { GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: repo, GITHUB_SHA: commit,
    GITHUB_RUN_ID: run, GITHUB_RUN_ATTEMPT: attempt };
  const cf = { WORKERS_CI: "1", WORKERS_CI_COMMIT_SHA: commit, WORKERS_CI_BUILD_UUID: build };
  if (github !== JSON.stringify(evidence(gh, repo, target, { count, sha256 })) ||
      workers !== JSON.stringify(evidence(cf, repo, target, { count, sha256 }))) {
    throw new Error("Build evidence mismatch");
  }
  return "MATCH_ONLY";
}
