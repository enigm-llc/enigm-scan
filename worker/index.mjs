import intelligenceV2 from "../src-tauri/resources/intelligence/bundle-v2.json";
import intelligenceV3 from "../src-tauri/resources/intelligence/bundle-v3.json";
import manifest from "../releases/manifest.json";
import verifiedUploads from "../releases/r2-versions.json";

const secure = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Cache-Control": "no-store",
};

/**
 * Anonymous counts for our own statistics: what happened, for which system
 * and version, and the country Cloudflare already infers for the request.
 * No IP address, user agent, cookie or identifier is ever recorded, so a
 * count cannot be tied to a person or linked to another count.
 */
function count(env, request, event, a = "", b = "", c = "") {
  try {
    const country =
      typeof request.cf?.country === "string" ? request.cf.country : "XX";
    env.STATS?.writeDataPoint({
      indexes: [event],
      blobs: [event, a, b, c, country],
      doubles: [1],
    });
  } catch {
    // Statistics never get in the way of a download.
  }
}

/**
 * The app names itself in its two requests at start as
 * "EnigmScan/<version> (<system>; <architecture>)". Only those exact,
 * known values are counted; anything else is "unknown".
 */
function appOf(request) {
  const match =
    /^EnigmScan\/(\d{1,3}\.\d{1,3}\.\d{1,3}) \((macos|windows|linux); (x86_64|aarch64)\)$/.exec(
      request.headers.get("User-Agent") ?? "",
    );
  return match
    ? { version: match[1], system: `${match[2]}-${match[3]}` }
    : { version: "unknown", system: "unknown" };
}

// Website pages counted as visits: one per page a browser opens, never the
// files it loads with it. Crawlers announce themselves and are left out.
// Each page exists in English at the root and under /es/, /fr/, /de/, /it/
// and /pt/; the count is per page, whatever the language.
const PAGES = {
  "/": "home",
  "/download": "download",
};
const LANGUAGE = /^\/(es|fr|de|it|pt)(?=\/|$)/;
const CRAWLER = /bot|crawl|spider|slurp|preview|monitor|curl|wget|python/i;
function countVisit(env, request, path) {
  const bare = path.replace(LANGUAGE, "") || "/";
  const page = PAGES[bare.length > 1 ? bare.replace(/\/$/, "") : bare];
  if (
    page &&
    request.method === "GET" &&
    request.headers.get("Sec-Fetch-Dest") === "document" &&
    !CRAWLER.test(request.headers.get("User-Agent") ?? "")
  )
    count(env, request, "visit", page);
}

// A fixed, reviewed manifest is the entire public surface of the private bucket.
// No uploads, listing, evidence storage or arbitrary object paths are exposed.
export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    // The old "how it works" page is now a section of the home page.
    if (/^\/(how-it-works|como-funciona)\/?$/.test(path))
      return Response.redirect(new URL("/#como", request.url), 301);
    if (!path.startsWith("/downloads/")) {
      countVisit(env, request, path);
      return env.ASSETS.fetch(request);
    }
    if (!["GET", "HEAD"].includes(request.method)) {
      return new Response(null, {
        status: 405,
        headers: { ...secure, Allow: "GET, HEAD" },
      });
    }
    // The signed indicators the app downloads when it starts: schema 3 for
    // current apps, schema 2 (the same release without the newer indicator
    // kinds) for apps before 1.1.
    const intelligence = {
      "/downloads/intelligence-v2.json": ["v2", intelligenceV2],
      "/downloads/intelligence-v3.json": ["v3", intelligenceV3],
    }[path];
    if (intelligence) {
      const [schema, bundle] = intelligence;
      // Each rule refresh is one app start: active use, not people.
      if (request.method === "GET") {
        const app = appOf(request);
        count(env, request, "rules", schema, app.version, app.system);
      }
      return new Response(
        request.method === "HEAD" ? null : JSON.stringify(bundle),
        {
          headers: { ...secure, "Content-Type": "application/json" },
        },
      );
    }
    if (path === "/downloads/manifest.json") {
      // The app reads this at start to offer a newer version; only the
      // app's requests are counted.
      const app = appOf(request);
      if (request.method === "GET" && app.version !== "unknown")
        count(env, request, "version_check", app.version, app.system);
      return new Response(
        request.method === "HEAD"
          ? null
          : JSON.stringify({
              ...manifest,
              files: manifest.files.filter((file) => file.published),
            }),
        {
          headers: { ...secure, "Content-Type": "application/json" },
        },
      );
    }
    const file = manifest.files.find(
      (file) => file.published && path === "/downloads/" + file.filename,
    );
    if (!file) return new Response(null, { status: 404, headers: secure });
    const etag = '"' + file.sha256 + '"';
    const headers = new Headers({
      ...secure,
      "Content-Type": "application/octet-stream",
      "Content-Disposition": `attachment; filename="${file.filename}"`,
      "Accept-Ranges": "bytes",
      ETag: etag,
      "X-Checksum-SHA256": file.sha256,
    });
    let offset = 0,
      length = file.bytes,
      partial = false;
    const range = request.headers.get("Range");
    const ifRange = request.headers.get("If-Range");
    if (request.method === "GET" && range && (!ifRange || ifRange === etag)) {
      const match = /^bytes=(\d*)-(\d*)$/.exec(range);
      if (match && (match[1] || match[2])) {
        if (match[1]) {
          offset = Number(match[1]);
          length =
            (match[2]
              ? Math.min(Number(match[2]), file.bytes - 1)
              : file.bytes - 1) -
            offset +
            1;
        } else {
          length = Math.min(Number(match[2]), file.bytes);
          offset = file.bytes - length;
        }
        partial = true;
      }
      if (
        !partial ||
        !Number.isSafeInteger(offset) ||
        !Number.isSafeInteger(length) ||
        offset >= file.bytes ||
        length <= 0
      ) {
        headers.set("Content-Range", `bytes */${file.bytes}`);
        return new Response(null, { status: 416, headers });
      }
    }
    try {
      const object =
        request.method === "HEAD"
          ? await env.RELEASES.head(file.key)
          : await env.RELEASES.get(
              file.key,
              partial ? { range: { offset, length } } : undefined,
            );
      if (!object) return new Response(null, { status: 404, headers: secure });
      // Served only while the object is the very upload whose complete read
      // matched the approved SHA-256: R2 gives every write a new version,
      // so any later write, even of the same bytes, is refused until it is
      // verified again. HEAD and ranges are checked against the same object.
      const verified = verifiedUploads[env.RELEASE_ENV]?.[file.key];
      if (
        typeof verified !== "string" ||
        verified.length === 0 ||
        object.version !== verified ||
        object.size !== file.bytes ||
        object.etag !== file.etag
      ) {
        await object.body?.cancel?.();
        return new Response(null, { status: 503, headers: secure });
      }
      // One download per complete request from the first byte; resumed
      // ranges are not counted again.
      if (request.method === "GET" && offset === 0)
        count(
          env,
          request,
          "download",
          file.platform,
          file.arch,
          manifest.version,
        );
      headers.set("Content-Length", String(length));
      if (partial)
        headers.set(
          "Content-Range",
          `bytes ${offset}-${offset + length - 1}/${file.bytes}`,
        );
      return new Response(request.method === "HEAD" ? null : object.body, {
        status: partial ? 206 : 200,
        headers,
      });
    } catch {
      return new Response(null, { status: 503, headers: secure });
    }
  },
};
