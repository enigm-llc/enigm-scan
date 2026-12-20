// Run from a reviewed checkout using authenticated, normalized log messages.
import { readFileSync } from "node:fs";
import { compare } from "./manifest.mjs";

try {
  const [expected, github, workers] = process.argv.slice(2);
  if (process.argv.length !== 5) throw new Error("Expected metadata and two logs");
  const read = (file) => readFileSync(file, "utf8");
  console.log(compare(read(github), read(workers), JSON.parse(read(expected))));
} catch {
  console.error("HOLD: build comparison failed");
  process.exitCode = 1;
}
