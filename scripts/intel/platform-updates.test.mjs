import { expect, it } from "vitest";
import { news, readPages, wentBack } from "./platform-updates.mjs";

const row = (...cells) =>
  `<tr>${cells.map((c) => `<td>${c}</td>`).join("")}</tr>`;
/** Three pages like the real ones, with what each test adds. */
const pages = ({ ios = [], patches = [], listed = [] } = {}) => ({
  apple: [
    ...ios.map(([version, date, note = ""]) =>
      row(
        `<a href="#">iOS ${version} and iPadOS ${version}</a>${note}`,
        "iPhone",
        date,
      ),
    ),
    ...Array.from({ length: 20 }, (_, i) =>
      row(`iOS 26.${i} and iPadOS 26.${i}`, "iPhone", "09 Nov 2026"),
    ),
    row("macOS 27.3", "Mac", "14 Dec 2026"),
  ].join("\n"),
  android: [...patches, "2026-12-01<br>2026-12-05"]
    .map((levels) => row("Bulletin", "en", "December", levels))
    .join("\n"),
  kev: JSON.stringify({
    catalogVersion: "2026.12.22",
    vulnerabilities: [
      ["Apple", "Multiple Products", "CVE-2026-1000"],
      ["Microsoft", "Windows", "CVE-2026-2000"],
      ...listed,
    ].map(([vendorProject, product, cveID]) => ({
      vendorProject,
      product,
      cveID,
      dateAdded: "2026-12-01",
    })),
  }),
});

it("says nothing while the last release knows everything", () => {
  const known = readPages(pages());
  expect(known.ios).toHaveLength(20);
  expect(known.android.latestPatch).toBe("2026-12-05");
  expect(known.exploited).toEqual({
    ios: [{ cve: "CVE-2026-1000", added: "2026-12-01" }],
    android: [],
  });
  expect(news(known, readPages(pages()))).toEqual([]);
});

it("tells each new release, patch and exploited vulnerability", () => {
  const known = readPages(pages());
  const found = readPages(
    pages({
      ios: [
        ["27.3.1", "21 Dec 2026"],
        [
          "18.7.13",
          "21 Dec 2026",
          " This update has no published CVE entries.",
        ],
      ],
      patches: ["2027-01-01<br>2027-01-05"],
      listed: [
        ["Android", "Framework", "CVE-2026-3000"],
        ["Apple", "iOS", "CVE-2026-4000"],
        ["Cisco", "IOS XE", "CVE-2026-5000"],
      ],
    }),
  );
  expect(news(known, found)).toEqual([
    "Apple: iOS 27.3.1, of 2026-12-21, is not in the last release",
    "Apple: iOS 18.7.13, of 2026-12-21, is not in the last release",
    "Android: the 2027-01-05 security patch is newer than the 2026-12-05 of the last release",
    "CISA: exploited vulnerabilities of iPhones added: CVE-2026-4000",
    "CISA: exploited vulnerabilities of Android phones added: CVE-2026-3000",
  ]);
  expect(wentBack(known, found)).toEqual([]);
  // An old copy of the pages is an error, and never news.
  expect(news(found, known)).toEqual([]);
  expect(wentBack(found, known).map((old) => old.source)).toEqual([
    "apple",
    "android",
  ]);
});

it("refuses pages it cannot read", () => {
  const good = pages();
  for (const [name, broken] of [
    ["apple", "<html>Just a moment...</html>"],
    ["android", "<html></html>"],
    ["kev", "<html></html>"],
  ])
    expect(() => readPages({ ...good, [name]: broken }), name).toThrow();
});
