// What the source converters share: reading a pinned checkout, telling
// specific indicators from shared infrastructure, and writing the STIX 2.1
// bundle and its provenance record that build-intelligence.mjs compiles.
// Offline and deterministic: the same inputs always produce the same bytes.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { BlockList, isIP } from "node:net";
import { gitHead } from "./git-head.mjs";

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Deterministic UUID-shaped identifier for `text`. */
export const uuid = (text) => {
  const h = sha256(text);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
};

/** The `--source=` checkout, refused unless it is at the pinned commit. */
export function checkout(name, commit) {
  const source = process.argv
    .slice(2)
    .find((a) => a.startsWith("--source="))
    ?.split("=")[1];
  if (!source || !existsSync(`${source}/.git`))
    throw new Error(`Provide --source=<checkout of ${name}>`);
  const head = gitHead(source);
  if (head !== commit)
    throw new Error(`Expected ${name} commit ${commit}, found ${head}`);
  return source;
}

/** Reads files of the checkout, recording each one's SHA-256. */
export function reader(source) {
  const inputs = [];
  const read = (path) => {
    const bytes = readFileSync(`${source}/${path}`);
    inputs.push({ path, sha256: sha256(bytes) });
    return bytes.toString("utf8");
  };
  return { read, inputs };
}

/** `example[.]com`, `hxxps[://]a.example.com/x` → `example.com`, `a.example.com`. */
export function host(raw) {
  const cleaned = raw
    .trim()
    .replaceAll("[.]", ".")
    .replaceAll("[://]", "://")
    .replace(/^h(?:xx|tt)ps?:\/\//i, "")
    .split("/")[0]
    .toLowerCase()
    .replace(/\.$/, "");
  return cleaned;
}

export const domainShape = (v) =>
  v.length <= 253 &&
  /\.[a-z]{2,63}$/.test(v) &&
  v.split(".").every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s));

/** Infrastructure shared by unrelated customers (CDN and cloud front ends,
 *  hosting platforms): it would match ordinary traffic. */
export function sharedInfrastructure() {
  const shared = JSON.parse(
    readFileSync("intelligence/shared-infrastructure.json", "utf8"),
  );
  const ips = new BlockList();
  for (const range of shared.ipRanges)
    for (const cidr of range.cidrs) {
      const [net, bits] = cidr.split("/");
      ips.addSubnet(net, Number(bits), isIP(net) === 6 ? "ipv6" : "ipv4");
    }
  return (kind, value) => {
    if (kind === "ip")
      return ips.check(value, isIP(value) === 6 ? "ipv6" : "ipv4");
    return kind === "domain" && shared.domains.includes(value);
  };
}

const PATTERNS = {
  sha256: (v) => `[file:hashes.sha256 = '${v}']`,
  ip: (v) => `[${isIP(v) === 6 ? "ipv6" : "ipv4"}-addr:value = '${v}']`,
  domain: (v) => `[domain-name:value = '${v}']`,
  app_id: (v) => `[app:id = '${v}']`,
};

/**
 * Writes the bundle and its provenance. Each family is
 * `{ key, name, description, date, url, indicators: [{ kind, value }] }`;
 * `date` (YYYY-MM-DD) is when the source published the indicators.
 */
export function writeBundle({
  output,
  provenance,
  sourceName,
  repository,
  commit,
  families,
  inputs,
  omitted,
}) {
  const objects = [];
  for (const family of families) {
    const created = `${family.date}T00:00:00.000Z`;
    const malwareId = `malware--${uuid(family.key)}`;
    const reference = { source_name: sourceName, url: family.url };
    objects.push({
      type: "malware",
      spec_version: "2.1",
      id: malwareId,
      created,
      modified: created,
      name: family.name,
      description: family.description,
      is_family: true,
      external_references: [reference],
    });
    const unique = new Map(
      family.indicators.map((i) => [`${i.kind}\0${i.value}`, i]),
    );
    for (const { kind, value } of [...unique.values()].sort((a, b) =>
      `${a.kind}${a.value}`.localeCompare(`${b.kind}${b.value}`, "en"),
    )) {
      const id = "indicator--" + uuid([family.key, kind, value].join(":"));
      objects.push(
        {
          type: "indicator",
          spec_version: "2.1",
          id,
          created,
          modified: created,
          valid_from: created,
          indicator_types: ["malicious-activity"],
          pattern_type: "stix",
          pattern: PATTERNS[kind](value),
          name: `${family.name} ${kind}`,
          external_references: [reference],
        },
        {
          type: "relationship",
          spec_version: "2.1",
          id: "relationship--" + uuid([id, malwareId].join(":")),
          created,
          modified: created,
          relationship_type: "indicates",
          source_ref: id,
          target_ref: malwareId,
        },
      );
    }
  }
  writeFileSync(
    output,
    JSON.stringify(
      {
        type: "bundle",
        id: "bundle--" + uuid([repository, commit].join("@")),
        objects,
      },
      null,
      1,
    ) + "\n",
  );
  writeFileSync(
    provenance,
    JSON.stringify({ repository, commit, inputs, omitted }, null, 2) + "\n",
  );
  console.log(
    JSON.stringify({
      output,
      sha256: sha256(readFileSync(output)),
      indicators: objects.filter((o) => o.type === "indicator").length,
      omitted,
    }),
  );
}
