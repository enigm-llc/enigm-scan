import { createHash, timingSafeEqual } from "node:crypto";

// Release-only verifier, deployed apart from the public website. After the
// publish workflow uploads an installer, it asks here for the R2 upload
// version of that object. The version is returned only when one complete
// read of the object, the same read the version belongs to, has exactly the
// size and SHA-256 of the approved package. Read-only: it never writes,
// lists or serves installer bytes.

const KEY =
  /^candidates\/[0-9a-f]{40}\/enigm-scan-[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{7}-[a-z0-9_-]+\.(dmg|zip|AppImage)$/;
const SHA256 = /^[0-9a-f]{64}$/;
const headers = {
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
};

const reply = (status, body) =>
  new Response(JSON.stringify(body), { status, headers });

/** Compares the token without revealing where it differs. */
function authorized(request, token) {
  if (typeof token !== "string" || token.length < 32) return false;
  const given = request.headers.get("Authorization") ?? "";
  const expected = createHash("sha256")
    .update("Bearer " + token)
    .digest();
  const actual = createHash("sha256").update(given).digest();
  return timingSafeEqual(expected, actual);
}

export async function verify(env, key, sha256, bytes) {
  const object = await env.RELEASES.get(key);
  if (!object) return reply(404, { error: "not_found" });
  if (object.size !== bytes) {
    await object.body?.cancel?.();
    return reply(409, { error: "size_mismatch" });
  }
  const hash = createHash("sha256");
  let read = 0;
  const reader = object.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    read += value.byteLength;
    if (read > bytes) {
      await reader.cancel();
      return reply(409, { error: "size_mismatch" });
    }
    hash.update(value);
  }
  if (read !== bytes || hash.digest("hex") !== sha256)
    return reply(409, { error: "digest_mismatch" });
  if (typeof object.version !== "string" || object.version.length === 0)
    return reply(409, { error: "version_missing" });
  return reply(200, { key, bytes, sha256, version: object.version });
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (request.method !== "POST" || path !== "/verify")
      return reply(404, { error: "not_found" });
    if (!authorized(request, env.VERIFY_TOKEN))
      return reply(401, { error: "unauthorized" });
    let body;
    try {
      body = await request.json();
    } catch {
      return reply(400, { error: "invalid_request" });
    }
    const { key, sha256, bytes } = body ?? {};
    if (
      typeof key !== "string" ||
      !KEY.test(key) ||
      typeof sha256 !== "string" ||
      !SHA256.test(sha256) ||
      !Number.isSafeInteger(bytes) ||
      bytes <= 0
    )
      return reply(400, { error: "invalid_request" });
    return verify(env, key, sha256, bytes);
  },
};
