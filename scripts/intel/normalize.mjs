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
export function normalizeValue(kind, raw) {
  switch (kind) {
    case "domain": {
      const v = raw.toLowerCase().replace(/\.$/, "");
      return v.length <= 253 &&
        v.includes(".") &&
        !isIP(v) &&
        v
          .split(".")
          .every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))
        ? v
        : null;
    }
    case "ip":
      return isIP(raw) ? raw.toLowerCase() : null;
    case "sha256":
    case "app_cert_sha256":
      return /^[a-fA-F0-9]{64}$/.test(raw) ? raw.toLowerCase() : null;
    case "app_cert_sha1":
      return /^[a-fA-F0-9]{40}$/.test(raw) ? raw.toLowerCase() : null;
    case "android_property":
      return plain(raw, 255) &&
        raw.includes(".") &&
        /^[A-Za-z0-9._-]+$/.test(raw)
        ? raw
        : null;
    case "process_name":
    case "file_name":
      return plain(raw, 255) && !raw.includes("/") ? raw : null;
    case "file_path":
      return plain(raw, 1024) && raw.includes("/") ? raw : null;
    case "configuration_profile_id":
      return plain(raw, 255) ? raw : null;
    case "email": {
      const v = raw.toLowerCase();
      const at = v.split("@");
      return plain(v, 254) && at.length === 2 && at[0] && at[1] && !/\s/.test(v)
        ? v
        : null;
    }
    case "app_id":
      return raw.length <= 255 &&
        raw.split(".").length >= 2 &&
        raw.split(".").every((p) => /^[A-Za-z0-9_-]+$/.test(p))
        ? raw
        : null;
  }
  return null;
}
