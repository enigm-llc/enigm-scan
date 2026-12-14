// @vitest-environment node
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
// @ts-expect-error Worker module is bundled separately by Wrangler.
import verifier from "./index.mjs";

const token = "t".repeat(40);
const key =
  "candidates/6269fc7c5dab04e45334b17857106cd138fc00c4/enigm-scan-1.3.0-6269fc7-linux-x64.AppImage";
const bytes = new TextEncoder().encode("synthetic installer bytes");
const sha256 = createHash("sha256").update(bytes).digest("hex");

function env(body = bytes, version = "upload-1") {
  return {
    VERIFY_TOKEN: token,
    RELEASES: {
      get: async (k: string) =>
        k === key
          ? {
              size: body.byteLength,
              version,
              body: new Response(body).body,
            }
          : null,
    },
  };
}
const ask = (e: object, body: object, auth = "Bearer " + token) =>
  verifier.fetch(
    new Request("https://verifier.example/verify", {
      method: "POST",
      headers: { Authorization: auth },
      body: JSON.stringify(body),
    }),
    e,
  );

describe("release verifier", () => {
  it("returns the upload version only after a full read matches the approved digest", async () => {
    const r = await ask(env(), { key, sha256, bytes: bytes.byteLength });
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual({
      key,
      bytes: bytes.byteLength,
      sha256,
      version: "upload-1",
    });
  });
  it("refuses a different object, size or digest without giving a version", async () => {
    const other = new TextEncoder().encode("synthetic installer byteZ");
    for (const [e, body, error] of [
      [env(other), { key, sha256, bytes: bytes.byteLength }, "digest_mismatch"],
      [env(), { key, sha256, bytes: bytes.byteLength + 1 }, "size_mismatch"],
      [
        env(),
        { key, sha256: "0".repeat(64), bytes: bytes.byteLength },
        "digest_mismatch",
      ],
    ] as const) {
      const r = await ask(e, body);
      expect(r.status).toBe(409);
      const answer = await r.json();
      expect(answer).toEqual({ error });
    }
    const missing = await ask(env(), {
      key: key.replace("linux", "windows"),
      sha256,
      bytes: bytes.byteLength,
    });
    expect(missing.status).toBe(404);
  });
  it("answers only an authorized, well-formed request to verify", async () => {
    const body = { key, sha256, bytes: bytes.byteLength };
    expect((await ask(env(), body, "Bearer wrong")).status).toBe(401);
    expect((await ask(env(), body, "")).status).toBe(401);
    expect(
      (await ask({ ...env(), VERIFY_TOKEN: "short" }, body, "Bearer short"))
        .status,
    ).toBe(401);
    for (const bad of [
      { ...body, key: "../private" },
      { ...body, key: "candidates/x/other.txt" },
      { ...body, sha256: "ABC" },
      { ...body, bytes: -1 },
    ])
      expect((await ask(env(), bad)).status).toBe(400);
    const get = await verifier.fetch(
      new Request("https://verifier.example/verify"),
      env(),
    );
    expect(get.status).toBe(404);
  });
});
