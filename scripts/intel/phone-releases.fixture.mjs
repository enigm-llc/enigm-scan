// For the test: loaded before platform-updates.mjs, it stands for the network.
// Apple has a new iOS, CISA answers with what is already known, and Google
// opens the connection and never sends the page. Time runs a hundred times
// faster, the same for every limit and every wait.
import { readFileSync } from "node:fs";

const known = JSON.parse(
  readFileSync("intelligence/platform-updates.json", "utf8"),
);
const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
const row = (...cells) =>
  `<tr>${cells.map((cell) => `<td>${cell}</td>`).join("")}</tr>`;
const release = ({ version, date }) => {
  const [year, month, day] = date.split("-");
  return row(`iOS ${version}`, "iPhone", `${day} ${MONTHS[month - 1]} ${year}`);
};

const FASTER = 100;
const timeout = AbortSignal.timeout.bind(AbortSignal);
AbortSignal.timeout = (ms) => timeout(ms / FASTER);
const wait = globalThis.setTimeout;
globalThis.setTimeout = (run, ms, ...rest) => wait(run, ms / FASTER, ...rest);
const started = Date.now();
const now = Date.now.bind(Date);
Date.now = () => started + (now() - started) * FASTER;

globalThis.fetch = async (address, { signal }) => {
  const { hostname } = new URL(address);
  if (hostname === "support.apple.com")
    return new Response(
      [{ version: "99.1", date: "2099-01-02" }, ...known.ios]
        .map(release)
        .join("\n"),
    );
  if (hostname === "www.cisa.gov")
    return Response.json({
      catalogVersion: known.kevVersion,
      vulnerabilities: [],
    });
  const slow = new ReadableStream({
    start(stream) {
      // As an open connection does, it keeps the script waiting.
      const connection = setInterval(() => {}, 1000);
      signal.addEventListener("abort", () => {
        clearInterval(connection);
        stream.error(signal.reason);
      });
    },
  });
  return new Response(slow);
};
