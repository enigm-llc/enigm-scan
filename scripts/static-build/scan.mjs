import { evidence, manifest } from "./manifest.mjs";

const files = manifest("dist-web", ["index.html", "_headers"]);
const {
  GITHUB_ACTIONS, GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT,
  WORKERS_CI, WORKERS_CI_COMMIT_SHA, WORKERS_CI_BUILD_UUID,
} = process.env;
const record = evidence({
  GITHUB_ACTIONS, GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT,
  WORKERS_CI, WORKERS_CI_COMMIT_SHA, WORKERS_CI_BUILD_UUID,
}, "enigm-llc/enigm-scan", "enigm-scan", files);
console.log("STATIC_BUILD_V2 " + JSON.stringify(record));
