import { inflateSync } from "node:zlib";
import type { buildPdf } from "./pdf";

/** For the tests: what a PDF draws, its compressed streams, opened. */
export function drawn(pdf: Awaited<ReturnType<typeof buildPdf>>) {
  const raw = Buffer.from(pdf.output("arraybuffer")).toString("latin1");
  return Array.from(
    // Exactly one line end after `stream` and one before `endstream`: the
    // compressed data itself may start or end with another.
    raw.matchAll(/\nstream\n([\s\S]*?)\nendstream/g),
    ([, data]) =>
      // A zlib stream, or data left as it is.
      data.startsWith("x")
        ? inflateSync(Buffer.from(data, "latin1")).toString("latin1")
        : data,
  ).join("\n");
}
