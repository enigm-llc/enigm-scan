// Normalization of indicator values, shared by the compiler and the checks
// of the files that name indicators by hand (withdrawn.json): a value matches
// however a source writes it, and malformed values are refused.
import { isIP } from "node:net";

// MVT splits STIX patterns on "=" and strips quotes/brackets: reject, never escape.
export const plain = (v, max) =>
  v.length > 0 &&
  v.length <= max &&
  v.trim() === v &&
  !/[\u0000-\u001f\u007f-\u009f='[\]\\]/.test(v);

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const keepIf = (ok, value) => (ok ? value : null);

function domain(raw) {
  const v = raw.toLowerCase().replace(/\.$/, "");
  const labels = v.split(".");
  return keepIf(
    v.length <= 253 &&
      labels.length > 1 &&
      !isIP(v) &&
      labels.every((s) => LABEL.test(s)),
    v,
  );
}

function email(raw) {
  const v = raw.toLowerCase();
  const [user, host, ...rest] = v.split("@");
  return keepIf(
    plain(v, 254) &&
      Boolean(user) &&
      Boolean(host) &&
      !rest.length &&
      !/\s/.test(v),
    v,
  );
}

const HEX = { 64: /^[a-fA-F0-9]{64}$/, 40: /^[a-fA-F0-9]{40}$/ };
const hex = (length) => (raw) =>
  keepIf(HEX[length].test(raw), raw.toLowerCase());

const NORMALIZE = {
  domain,
  email,
  ip: (raw) => keepIf(Boolean(isIP(raw)), raw.toLowerCase()),
  sha256: hex(64),
  app_cert_sha256: hex(64),
  app_cert_sha1: hex(40),
  android_property: (raw) =>
    keepIf(
      plain(raw, 255) && raw.includes(".") && /^[A-Za-z0-9._-]+$/.test(raw),
      raw,
    ),
  process_name: (raw) => keepIf(plain(raw, 255) && !raw.includes("/"), raw),
  file_name: (raw) => keepIf(plain(raw, 255) && !raw.includes("/"), raw),
  file_path: (raw) => keepIf(plain(raw, 1024) && raw.includes("/"), raw),
  configuration_profile_id: (raw) => keepIf(plain(raw, 255), raw),
  app_id: (raw) =>
    keepIf(
      raw.length <= 255 &&
        raw.split(".").length >= 2 &&
        raw.split(".").every((p) => /^[A-Za-z0-9_-]+$/.test(p)),
      raw,
    ),
};

/** The value as the bundle stores it, or null when it is not one. */
export function normalizeValue(kind, raw) {
  return Object.hasOwn(NORMALIZE, kind) ? NORMALIZE[kind](raw) : null;
}
