/*
 * The website shows the app's own screens, not pictures of them. This page
 * runs the desktop app in the browser with sample data and a stand-in for
 * its native side, so each screen can be embedded on scan.enigm.io. Nothing
 * here touches a phone or sends anything anywhere.
 *
 *   demo.html?screen=<welcome|search|copy|analysis|report|finding>
 *            &lang=<es|en|fr|de|it|pt>&theme=<light|dark>
 *            &focus=<x>,<y>   show only the phone, its centre on a point, and
 *                             the figures beside it
 */
import { keepSettingsInMemory } from "../shared/settings";

type Screen = "welcome" | "search" | "copy" | "analysis" | "report" | "finding";

const params = new URLSearchParams(location.search);
const screen = (params.get("screen") ?? "welcome") as Screen;
const startedAt = Date.now();
const now = new Date();

// The signs of a sample Android report: a stalkerware app, its file and its server, plus
// the kind of review point an ordinary phone can show.
const androidSigns = [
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

// The same on an iPhone, for the report the website's scan ends in.
const iPhoneSigns = [
  [
    "high",
    "known_processname_indicator",
    "shutdown.log: com.example.agent",
    "mvt.4f0c2a91-7d1e-4b8a-9c11-2e5d0b7a6f31",
    "https://github.com/AmnestyTech/investigations",
  ],
  [
    "high",
    "known_filename_indicator",
    "Library/Caches/com.example.agent.plist",
    "mvt.8a7b6c5d-1e2f-4a3b-8c9d-0e1f2a3b4c5d",
    "https://github.com/AmnestyTech/investigations",
  ],
  [
    "medium",
    "known_domain_indicator",
    "Library/Preferences/com.example.reader.plist: api.track-device.example",
    "mvt.1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5e",
    "https://github.com/AmnestyTech/investigations",
  ],
  [
    "low",
    "suspicious_link",
    "apple-id-verify.com: apple-id-verify.com combines the name apple with other words but is not owned by apple. Seen 1 time(s) in SMS or iMessage on 2026-11-01T10:00:00+00:00, e.g. https://apple-id-verify.com/a",
    "enigm.heuristic.suspicious_link",
    "https://github.com/enigm-llc/enigm-scan",
  ],
];
const onAndroid = screen === "finding";
const sample = onAndroid ? androidSigns : iPhoneSigns;
const reviewPoint = onAndroid
  ? {
      limitation:
        "Installing outside an app store is common for legitimate apps too. This is a point to review, not an indicator of infection.",
      recommendation:
        "Check that you recognise every app listed. Uninstall any you did not install yourself.",
    }
  : {
      limitation:
        "Review point: the domain imitates a trusted brand, is a bare address or is on a free service that hides who runs it. Spyware and phishing are often delivered this way, but this alone does not show that the link was opened or that anything was installed.",
      recommendation:
        "Do not open the link. If you opened it, note when, keep the phone as it is and ask an expert to review the device; the date helps them look for traces.",
    };

const report = {
  schemaVersion: 1,
  startedAt: new Date(now.getTime() - 23 * 60_000).toISOString(),
  finishedAt: now.toISOString(),
  device: onAndroid ? "android" : "ios",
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
      "mvt_Tombstones",
      "skipped",
      "Extraction: skipped; indicator matching: skipped.",
    ],
    [
      "mvt_artifact_analysis",
      "completed",
      "MVT modules that read data of this phone and compared it with known indicators: 16; with nothing to read or compare: 9; failed: 0.",
    ],
  ]
    .filter(([id]) => onAndroid || !/android|Tombstones/.test(id))
    .map(([id, status, detail]) => ({ id, name: id, status, detail })),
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
        ? [reviewPoint.limitation]
        : [
            "Published indicator: 2026-10-20. Historical infrastructure may have changed ownership. A match alone does not prove infection.",
          ],
      recommendation: review
        ? reviewPoint.recommendation
        : "Preserve the report and consult a qualified incident responder before modifying the device.",
    };
  }),
  limitations: ["Sample data, shown on the website."],
  engines: [
    { name: onAndroid ? "mvt-android" : "mvt-ios", version: "2026.10.12" },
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
        rules: 12478,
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
html.only-card details.finding.shown { position: fixed; inset: 0 auto auto 0; width: 100vw; margin: 0; z-index: 1; }
/* Narrow, on phones: without its number, everything on one left edge. */
@media (max-width: 600px) { html.only-card .finding-index { display: none; } }`);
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

// Keep the phone's centre on a point of the page, for embeds that only show
// that part of the window: from one screen to the next only what the phone
// and the figures beside it say changes.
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
      const next = [
        Math.round(focus[0] - (box.left - shift[0] + box.width / 2)),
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
