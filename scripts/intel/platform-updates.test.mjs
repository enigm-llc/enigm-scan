import { expect, it, vi } from "vitest";
import { BUDGET, news, READERS, readSource } from "./platform-updates.mjs";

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

const readPages = ({ apple, android, kev }) => ({
  ...READERS.apple.read(apple),
  ...READERS.android.read(android),
  ...READERS.kev.read(kev),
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
});

it("asks again for an old copy, and keeps to itself a page that fails", async () => {
  const old = pages();
  const now = pages({ patches: ["2027-01-05"] });
  const known = readPages(now);
  const ask = async (answers) => {
    const asked = [];
    const result = await readSource(
      "android",
      known,
      async (_url, again) => {
        asked.push(again);
        const answer = answers[Math.min(again, answers.length - 1)];
        if (answer instanceof Error) throw answer;
        return answer;
      },
      0,
    );
    return { ...result, asked };
  };
  expect(await ask([now.android])).toMatchObject({ asked: [0] });
  // An old copy, a failure and a page that does not parse, then a good one.
  expect(
    await ask([old.android, new Error("HTTP 500"), "<html>", now.android]),
  ).toEqual({
    page: now.android,
    found: { android: { latestPatch: "2027-01-05" } },
    asked: [0, 1, 2, 3],
  });
  expect(await ask([old.android])).toEqual({
    failed: "an old copy, of 2026-12-05, when 2027-01-05 is already recorded",
    asked: [0, 1, 2, 3],
  });
  expect((await ask([new Error("no answer in time")])).failed).toBe(
    "no answer in time",
  );
});

it("ends within its budget however slow a page is", async () => {
  vi.useFakeTimers();
  try {
    const limits = [];
    const started = Date.now();
    // Each try takes all it is given, and fails.
    const result = readSource("kev", {}, async (_url, _again, limit) => {
      limits.push(limit);
      await new Promise((resolve) => setTimeout(resolve, limit));
      throw new Error("no answer in time");
    });
    await vi.runAllTimersAsync();
    expect(await result).toEqual({ failed: "no answer in time" });
    expect(Date.now() - started).toBeLessThanOrEqual(BUDGET);
    expect(limits.length).toBeGreaterThan(2);
    expect(Math.min(...limits)).toBeGreaterThan(0);
  } finally {
    vi.useRealTimers();
  }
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
