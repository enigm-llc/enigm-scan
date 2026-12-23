// What the last release does not know of new iOS and Android versions, for the
// daily check (check-sources.mjs). platform-updates.mjs runs apart, so that
// nothing it meets in three public pages can stop the rest of the check.
import { execFileSync } from "node:child_process";
import { BUDGET } from "./platform-updates.mjs";

/** One sentence for each thing that is new or could not be read. `node` are
 *  options for Node, which the test uses to replace the network. */
export function phoneReleases(node = []) {
  try {
    const news = execFileSync(
      process.execPath,
      [...node, "scripts/intel/platform-updates.mjs", "--check"],
      {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        // More than its slowest page may take: it always gets to say what the
        // others had.
        timeout: BUDGET + 30_000,
      },
    );
    return JSON.parse(news);
  } catch (error) {
    // What the script said, or how it ended.
    const said = /Error(?: \[\w+\])?: (.+)/.exec(String(error.stderr))?.[1];
    const ended = error.status
      ? `it ended with ${error.status}`
      : error.message.split("\n")[0];
    return [
      `Phone releases: could not be checked (${said ?? error.code ?? ended})`,
    ];
  }
}
