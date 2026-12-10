import { expect, it } from "vitest";
import { normalizeValue } from "./normalize.mjs";

it("normalizes each kind as the bundle stores it", () => {
  expect(normalizeValue("domain", "Example.COM.")).toBe("example.com");
  expect(normalizeValue("domain", "1.2.3.4")).toBeNull();
  expect(normalizeValue("domain", "-bad.com")).toBeNull();
  expect(normalizeValue("ip", "2001:DB8::1")).toBe("2001:db8::1");
  expect(normalizeValue("sha256", "A".repeat(64))).toBe("a".repeat(64));
  expect(normalizeValue("app_cert_sha1", "a".repeat(64))).toBeNull();
  expect(normalizeValue("email", "Spy@Example.com")).toBe("spy@example.com");
  expect(normalizeValue("email", "a@b@c")).toBeNull();
  expect(normalizeValue("file_path", "/private/var/db/x")).toBe(
    "/private/var/db/x",
  );
  expect(normalizeValue("process_name", "a/b")).toBeNull();
  expect(normalizeValue("app_id", "com.example.app")).toBe("com.example.app");
  expect(normalizeValue("file_name", "x'y")).toBeNull();
});

it("refuses unknown kinds, including inherited names", () => {
  expect(normalizeValue("domian", "example.com")).toBeNull();
  expect(normalizeValue("toString", "x")).toBeNull();
});
