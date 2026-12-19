// Portable Node 22 implementation. Only the adapter knows the product and output root.
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");

export function manifest(root, required = []) {
  const paths = [];
  function walk(dir, prefix) {
    if (!lstatSync(dir).isDirectory()) throw Error("Expected a real directory");
    for (const name of readdirSync(dir)) {
      if (!/^[A-Za-z0-9._-]+$/.test(name)) throw Error("Unsupported asset path");
      const file = join(dir, name);
      const stat = lstatSync(file);
      if (stat.isDirectory()) walk(file, prefix + name + "/");
      else if (stat.isFile() && stat.nlink === 1) paths.push(prefix + name);
      else throw Error("Linked or special asset");
    }
  }
  walk(root, "");
  const names = new Set(paths.map((p) => p.toLowerCase()));
  if (!paths.length || names.size !== paths.length || required.some((p) => !paths.includes(p))) {
    throw Error("Empty, ambiguous or incomplete output");
  }
  const lines = paths.sort().map((p) => hash(readFileSync(join(root, p))) + "  ./" + p + "\n");
  const text = lines.join("");
  return { text, count: paths.length, sha256: hash(text) };
}

export function evidence(env, repo, target, files) {
  const cf = env.WORKERS_CI === "1";
  const gh = env.GITHUB_ACTIONS === "true";
  if (cf && gh) throw Error("Ambiguous build origin");
  const source = cf ? "workers" : gh ? "github" : "local";
  const commit = cf ? env.WORKERS_CI_COMMIT_SHA : gh ? env.GITHUB_SHA : null;
  const run = cf ? env.WORKERS_CI_BUILD_UUID : gh ? env.GITHUB_RUN_ID : null;
  const attempt = gh ? env.GITHUB_RUN_ATTEMPT : null;
  const positive = (v) => typeof v === "string" && /^[1-9][0-9]*$/.test(v);
  if ((cf || gh) && !/^[0-9a-f]{40}$/.test(commit ?? "")) throw Error("Invalid commit");
  if (cf && !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(run ?? "")) {
    throw Error("Invalid build UUID");
  }
  if (gh && (!positive(run) || !positive(attempt) || !env.GITHUB_REPOSITORY)) {
    throw Error("Invalid Actions identity");
  }
  return { schema: 1, repo: gh ? env.GITHUB_REPOSITORY : repo, target, source,
    commit, run, attempt, count: files.count, sha256: files.sha256 };
}

// The collector must authenticate both logs and supply independent run identities.
export function compare(githubLog, workersLog, expected) {
  function one(log) {
    const rows = log.split(/\r?\n/).filter((line) => line.includes("STATIC_BUILD_V1 "));
    if (rows.length !== 1) throw Error("Missing or duplicate build record");
    return rows[0].slice(rows[0].indexOf("STATIC_BUILD_V1 ") + "STATIC_BUILD_V1 ".length);
  }
  const github = one(githubLog);
  const workers = one(workersLog);
  const { count, sha256 } = JSON.parse(github);
  const { repo, target, commit, run, attempt, build } = expected;
  if (!repo || !target || !Number.isSafeInteger(count) || count < 1 ||
      typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) throw Error("Invalid manifest");
  const gh = { GITHUB_ACTIONS: "true", GITHUB_REPOSITORY: repo, GITHUB_SHA: commit,
    GITHUB_RUN_ID: run, GITHUB_RUN_ATTEMPT: attempt };
  const cf = { WORKERS_CI: "1", WORKERS_CI_COMMIT_SHA: commit, WORKERS_CI_BUILD_UUID: build };
  if (github !== JSON.stringify(evidence(gh, repo, target, { count, sha256 })) ||
      workers !== JSON.stringify(evidence(cf, repo, target, { count, sha256 }))) {
    throw Error("Build evidence mismatch");
  }
  return "MATCH_ONLY";
}
