import { inflateSync } from "node:zlib";
import type { buildPdf } from "./pdf";

/** For the tests: what a PDF draws, its compressed streams, opened. */
export function drawn(pdf: Awaited<ReturnType<typeof buildPdf>>) {
  const raw = Buffer.from(pdf.output("arraybuffer")).toString("latin1");
  return Array.from(
    raw.matchAll(/stream\r?\n([\s\S]*?)\r?\nendstream/g),
    ([, data]) => {
      try {
        return inflateSync(Buffer.from(data, "latin1")).toString("latin1");
      } catch {
        return data;
      }
    },
  ).join("\n");
}
