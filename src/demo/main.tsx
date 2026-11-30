/*
 * The website shows the app's own screens, not pictures of them. This page
 * runs the desktop app in the browser with sample data and a stand-in for
 * its native side, so each screen can be embedded on scan.enigm.io. Nothing
 * here touches a phone or sends anything anywhere.
 *
 *   demo.html?screen=<welcome|search|copy|analysis|report|finding>
 *            &lang=<es|en|fr|de|it|pt>&theme=<light|dark>
 *            &focus=<x>,<y>   keep the phone and its figures centred on a point
 */
import { keepSettingsInMemory } from "../shared/settings";

type Screen = "welcome" | "search" | "copy" | "analysis" | "report" | "finding";

const params = new URLSearchParams(location.search);
const screen = (params.get("screen") ?? "welcome") as Screen;
const startedAt = Date.now();
const now = new Date();

// A sample Android report: a stalkerware app, its file and its server, plus
// the kind of review point an ordinary phone can show.
const sample = [
  [
    "high",
    "known_appid_indicator",
    "installed app com.android.sysmonitor.service",
    "mvt.4f0c2a91-7d1e-4b8a-9c11-2e5d0b7a6f31",
    "https://stopstalkerware.org/",
  ],
  [
    "high",
    "known_sha256_indicator",
    "APK of com.android.sysmonitor.service: 9e1f4b7c2a0d5e8f3b6c1a4d7e0f2b5c8a1d4e7f0b3c6a9d2e5f8b1c4a7d0e3f",
    "mvt.8a7b6c5d-1e2f-4a3b-8c9d-0e1f2a3b4c5d",
    "https://github.com/AssoEchap/stalkerware-indicators",
  ],
  [
    "medium",
    "known_domain_indicator",
    "open network connection: api.track-device.example",
    "mvt.1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5e",
    "https://github.com/AssoEchap/stalkerware-indicators",
  ],
  [
    "low",
    "android_sideloaded_apps",
    "2 app(s) not installed from a known app store: com.android.sysmonitor.service, org.example.files",
    "enigm.heuristic.sideloaded",
    "https://github.com/enigm-llc/enigm-scan",
  ],
];

const report = {
  schemaVersion: 1,
  startedAt: new Date(now.getTime() - 23 * 60_000).toISOString(),
  finishedAt: now.toISOString(),
  device: "android",
  artifactsAnalyzed: 4182,
  networkConnections: 37,
  checks: [
    [
      "local_indicators",
      "completed",
      "4182 files read; 2380441600 bytes examined.",
    ],
    [
      "android_app_inventory",
      "completed",
      "214 installed packages (61 user-installed) compared with signed app identifiers.",
    ],
    [
      "android_network_snapshot",
      "completed",
      "37 public addresses with open sockets compared with known spyware infrastructure.",
    ],
    [
      "android_network_settings",
      "completed",
      "Private DNS is automatic or not reported. No global HTTP proxy.",
    ],
    ["mvt_alert_import", "completed", "16 alert output files parsed."],
    [
      "mvt_tombstones",
      "skipped",
      "Extraction: skipped; indicator matching: skipped.",
    ],
  ].map(([id, status, detail]) => ({ id, name: id, status, detail })),
  findings: sample.map(([severity, category, evidence, rule, source], i) => {
    const review = rule.includes("heuristic");
    return {
      id: "sample." + i,
      category,
      source,
      evidence,
      severity,
      confidence: review ? "low" : "medium",
      timestamp:
        i % 2
          ? null
          : new Date(now.getTime() - (i + 1) * 26 * 3_600_000).toISOString(),
      rule,
      ruleVersion: "2026112501",
      limitations: review
        ? [
            "Installing outside an app store is common for legitimate apps too. This is a point to review, not an indicator of infection.",
          ]
        : [
            "Published indicator: 2026-10-20. Historical infrastructure may have changed ownership. A match alone does not prove infection.",
          ],
      recommendation: review
        ? "Check that you recognise every app listed. Uninstall any you did not install yourself."
        : "Preserve the report and consult a qualified incident responder before modifying the device.",
    };
  }),
  limitations: ["Sample data, shown on the website."],
  engines: [
    { name: "mvt-android", version: "2026.10.12" },
    { name: "adb", version: "37.0.1" },
  ],
  ruleBundleVersion: "2026112501",
  cleanup: "completed",
};

const acquisition = {
  kept: 68000,
  discarded: 34210,
  receivedBytes: 61.4e9,
  storedBytes: 25.3e9,
};

function scanStatus() {
  const seconds = (Date.now() - startedAt) / 1000;
  switch (screen) {
    case "copy":
      return {
        phase: "acquiring",
        artifacts: 0,
        error: null,
        report: null,
        acquisition: {
          ...acquisition,
          phase: "acquiring",
          percent: Math.min(99, 37 + seconds / 4),
        },
      };
    case "analysis":
      return {
        phase: "forensics",
        artifacts: 83200,
        stepDone: Math.min(39, Math.floor(seconds / 25)),
        stepTotal: 40,
        error: null,
        report: null,
        acquisition: { ...acquisition, phase: "forensics", storedBytes: 0 },
      };
    case "report":
    case "finding":
      return { phase: "completed", artifacts: 120317, error: null, report };
    default:
      return { phase: "ready", artifacts: 0, error: null, report: null };
  }
}

const iPhone = {
  id: "00008130-DEMO",
  platform: "ios",
  authorized: true,
  name: "iPhone 15 Pro",
};

// The native side, as the app asks for it.
async function answer(command: string): Promise<unknown> {
  switch (command) {
    case "capabilities":
      return {
        connectorProtocol: 1,
        rules: 12461,
        ruleVersion: 2026112301,
        iosUsb: true,
        androidUsb: true,
        mvtIos: true,
        mvtAndroid: true,
        iosDiagnostics: true,
        devicePolling: true,
        androidConnections: true,
      };
    case "update_intelligence":
      return true;
    case "scan_status":
      return scanStatus();
    case "list_devices":
    case "refresh_devices":
      // On the search screen the app keeps looking, as it does while
      // someone plugs their phone in.
      return screen === "search" ? new Promise(() => {}) : [iPhone];
    case "connector_state":
      return { open: true, paired: true };
    default:
      return null;
  }
}

Object.assign(window, {
  __TAURI_INTERNALS__: { invoke: answer, transformCallback: () => 0 },
});
// The theme and language come from the address and stay in memory: the
// demo stores nothing in the visitor's browser. Only known values are used.
const pick = (value: string | null, allowed: string[], fallback: string) =>
  value && allowed.includes(value) ? value : fallback;
keepSettingsInMemory({
  "enigm-scan-appearance": pick(params.get("theme"), ["light", "dark"], "dark"),
  "enigm-scan-language": pick(
    params.get("lang"),
    ["es", "en", "fr", "de", "it", "pt"],
    "en",
  ),
});

const css = (text: string) =>
  document.head.append(
    Object.assign(document.createElement("style"), { textContent: text }),
  );
const pause = (ms: number) => new Promise((done) => setTimeout(done, ms));
const click = (selector: string) =>
  (document.querySelector(selector) as HTMLElement | null)?.click();

// The finding card alone: everything else stays hidden from the first frame.
if (screen === "finding") {
  css(`html.only-card, html.only-card body { background: transparent; overflow: hidden; }
html.only-card body * { visibility: hidden; animation: none !important; }
html.only-card details.finding.shown, html.only-card details.finding.shown * { visibility: visible; opacity: 1; }
html.only-card details.finding.shown { position: fixed; inset: 0 auto auto 0; width: 100vw; margin: 0; z-index: 1; }`);
  document.documentElement.classList.add("only-card");
}

await import("../main");
if (screen === "search") {
  // From the welcome screen to the phone search, as a person would.
  // One step after another, each a moment after the last.
  const steps = [
    ".welcome-start",
    ".compact-consent input",
    ".flow-action .primary",
  ];
  await steps.reduce(
    (previous, step) =>
      previous.then(() => {
        click(step);
        return pause(450);
      }),
    pause(900),
  );
}

if (screen === "finding") {
  const show = () => {
    const card = document.querySelector(
      "details.finding",
    ) as HTMLDetailsElement | null;
    if (!card) {
      setTimeout(show, 150);
      return;
    }
    card.open = true;
    card.classList.add("shown");
  };
  show();
}

// Keep the phone and the figures beside it centred on a point of the page,
// for embeds that only show that part of the window.
const focus = params.get("focus")?.split(",").map(Number);
if (focus?.length === 2) {
  css(
    "body * { visibility: hidden; } .phone-stage, .phone-stage * { visibility: visible; }",
  );
  let shift = [0, 0];
  const centre = () => {
    const stage = document.querySelector(".phone-stage") as HTMLElement | null;
    const phone = stage?.querySelector(".phone");
    if (stage && phone) {
      const box = phone.getBoundingClientRect();
      let right = box.right;
      for (const el of stage.querySelectorAll("*")) {
        if (el.children.length || el.closest(".phone")) continue;
        const range = document.createRange();
        range.selectNodeContents(el);
        const text = range.getBoundingClientRect();
        if (text.width) right = Math.max(right, text.right);
      }
      const next = [
        Math.round(focus[0] - (box.left - shift[0] + right - shift[0]) / 2),
        Math.round(focus[1] - (box.top - shift[1] + box.height / 2)),
      ];
      if (next[0] !== shift[0] || next[1] !== shift[1]) {
        shift = next;
        stage.style.transform = `translate(${shift[0]}px, ${shift[1]}px)`;
      }
    }
    requestAnimationFrame(centre);
  };
  requestAnimationFrame(centre);
}
