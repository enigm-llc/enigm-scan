import { evidence, manifest } from "./manifest.mjs";

const files = manifest("dist-web", ["index.html", "_headers"]);
const record = evidence(process.env, "enigm-llc/enigm-scan", "enigm-scan", files);
console.log("STATIC_BUILD_V1 " + JSON.stringify(record));
