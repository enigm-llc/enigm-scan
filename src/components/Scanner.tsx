import { useEffect, useRef, useState } from "react";
import { clock } from "../shared/clock";
import { FolderOpen, LoaderCircle } from "lucide-react";
import {
  native,
  type AgentStatus,
  type Capabilities,
  type Device,
} from "../core/agent";
import { parseReport, type ScanReport } from "../core/report";
import { preloadPdf } from "../core/pdf-loader";
import { DEEP_CHECK_KEY, PHONE_KEY } from "../core/scan-choices";
import { agentDictionaries } from "../shared/i18n/agent";
import { productCopy } from "../shared/i18n/product";
import type { Language, Copy } from "../shared/i18n/i18n";
import { DeviceIcon } from "./Brand";
import { PhoneStage, type PhoneScreen } from "./PhoneStage";
import { dismissErrors, toast } from "../desktop/toast";
import { Notice } from "./Notice";
import { flowCopy, type FlowCopy } from "../shared/i18n/flow";
import { ScanProgress } from "./ScanProgress";
import { useGlide } from "./glide";
import { deviceErrorCopy, deviceErrorCode } from "../shared/i18n/device-errors";

/** Nothing running, and nothing to tell. */
const READY: AgentStatus = {
  phase: "ready",
  artifacts: 0,
  error: null,
  report: null,
};
/** The connection opened by the last search is no longer there. */
const USB_SESSION_OVER = new Set([
  "adb_session_required",
  "adb_session_expired",
  "device_not_authorized",
]);
const APPLE_DEVICES = "https://apps.microsoft.com/detail/9np83lwlpz9k";

/** Ends the scan on the app, retrying briefly while it is still busy. */
async function clearSession(attempt = 0): Promise<void> {
  try {
    await native("finish_scan");
  } catch {
    if (attempt >= 39) return;
    await new Promise((done) => setTimeout(done, 150));
    return clearSession(attempt + 1);
  }
}

/** The deep check's line once chosen: its steps, the buttons to press while
 * the app waits (or to unlock the phone first), then that it is ready. */
function deepHint(
  f: FlowCopy,
  confirmed: boolean,
  prep: AgentStatus | null,
): string {
  if (confirmed) return f.deepReadyHint;
  if (prep?.phase !== "deep_wait") return f.optionDeepSteps;
  return prep.acquisition?.locked ? f.deepUnlockHint : f.deepWaitHint;
}

export function Scanner({
  language,
  t,
  onReport,
  onCancelled,
}: Readonly<{
  language: Language;
  t: Copy;
  onReport: (report: ScanReport) => void;
  /** The scan was cancelled and its session cleared: start again from the
   *  first step. */
  onCancelled?: () => void;
}>) {
  const a = agentDictionaries[language],
    c = productCopy[language],
    f = flowCopy[language];
  // Load the PDF exporter ahead of the report.
  useEffect(preloadPdf, []);
  const [caps, setCaps] = useState<Capabilities | null>(null),
    [capError, setCapError] = useState(false);
  const [method, setMethod] = useState<"usb" | "files">("usb");
  // Kept for this tab too: a reload during an Android copy must not draw an
  // iPhone or show iPhone figures.
  const [device, setDevice] = useState<"ios" | "android">(() =>
    sessionStorage.getItem(PHONE_KEY) === "android" ? "android" : "ios",
  );
  const chooseDevice = (value: "ios" | "android") => {
    setDevice(value);
    sessionStorage.setItem(PHONE_KEY, value);
  };
  // iPhone: observe its traffic for 2 minutes (off unless asked).
  const [networkConsent, setNetworkConsent] = useState(false);
  // Android: read its open connections (no wait; off unless asked, as on
  // iPhone).
  const [androidConnections, setAndroidConnections] = useState(false);
  // iPhone deep check: the owner presses buttons during the copy.
  // Kept for this tab, so a reload during the copy still shows its steps.
  const [deepConsent, setDeepConsent] = useState(
    () => sessionStorage.getItem(DEEP_CHECK_KEY) === "1",
  );
  const saveDeepConsent = (value: boolean) => {
    setDeepConsent(value);
    if (value) sessionStorage.setItem(DEEP_CHECK_KEY, "1");
    else sessionStorage.removeItem(DEEP_CHECK_KEY);
  };
  const [consent, setConsent] = useState(false),
    [evidence, setEvidence] = useState("");
  // iPhone paired while searching: "Trust" happens there, as Android asks to
  // allow USB debugging, and the copy then waits for Start on the ready step
  // (and for the deep check's confirmation, when it is chosen there).
  const [prep, setPrep] = useState<AgentStatus | null>(null);
  const preparing = useRef<string | null>(null);
  // The words slide when a line comes or goes, never jump.
  const glide = useGlide<HTMLDivElement>(".flow-action > *");
  const [devices, setDevices] = useState<Device[]>([]),
    [selected, setSelected] = useState<Device | null>(null);
  const iphoneUsb =
    method === "usb" && selected?.platform === "ios" && !!caps?.iosUsb;
  const trusted = ["trusted", "deep_wait", "deep_ready"].includes(
    prep?.phase ?? "",
  );
  const deepChosen = iphoneUsb && deepConsent;
  const prepConfirmed =
    deepChosen &&
    (prep?.phase === "deep_ready" ||
      (prep?.phase === "deep_wait" && !!prep.acquisition?.sysdiagnose));
  const [finding, setFinding] = useState(false),
    [searched, setSearched] = useState(false),
    [error, setError] = useState(false);
  const [discoveryError, setDiscoveryError] = useState<string | null>(null);
  // Failures the person can fix on the phone keep the chosen phone, so
  // "Try again" restarts the scan without going back through the steps.
  const RETRYABLE = new Set([
    "device_not_trusted",
    "device_trust_denied",
    "device_locked",
    "device_passcode_timeout",
    "device_cancelled",
    "device_disconnected",
  ]);
  const [searchRound, setSearchRound] = useState(0);
  const [now, setNow] = useState(() => Date.now());
  const [androidWait, setAndroidWait] = useState<{
    start: number;
    timedOut: boolean;
  } | null>(null);
  const detectionCopy = deviceErrorCopy[language];
  // Errors belong to this screen: they do not follow the person elsewhere.
  useEffect(() => dismissErrors, []);
  const [encrypted, setEncrypted] = useState(false),
    [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false),
    [starting, setStarting] = useState(false);
  const [status, setStatus] = useState<AgentStatus>({
    phase: "ready",
    artifacts: 0,
    error: null,
    report: null,
  });
  const running = useRef(false),
    lock = useRef(false),
    callback = useRef(onReport);
  callback.current = onReport;
  const cancelledCallback = useRef(onCancelled);
  cancelledCallback.current = onCancelled;
  async function showCapabilities() {
    try {
      setCaps(await native<Capabilities>("capabilities"));
    } catch {}
  }
  // What the app can do comes first, so the search is ready at once; the
  // signed rules are refreshed afterwards and the figures follow.
  async function refresh() {
    let loaded = false;
    const load = async () => {
      setCaps(await native<Capabilities>("capabilities"));
      setCapError(false);
      loaded = true;
    };
    try {
      await load();
    } catch {}
    try {
      await native<boolean>("update_intelligence");
      await load();
    } catch {}
    if (!loaded) setCapError(true);
  }
  useEffect(() => {
    void native<AgentStatus>("scan_status")
      .then((next) => {
        if (next.report) {
          callback.current(parseReport(JSON.stringify(next.report)));
          return;
        }
        if (
          [
            "awaiting_trust",
            "deep_wait",
            "awaiting_passcode",
            "passcode_retry",
            "acquiring",
            "capturing",
            "decrypting",
            "analyzing",
            "forensics",
            "network",
            "finalizing",
          ].includes(next.phase)
        ) {
          running.current = true;
          setStatus(next);
          setBusy(true);
          // A scan already running still shows how many indicators it uses.
          void showCapabilities();
          return;
        }
        void refresh();
      })
      .catch(() => setCapError(true));
    return () => {
      if (running.current) void native("cancel_scan").catch(() => {});
    };
  }, []);
  useEffect(() => {
    if (!busy) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const next = await native<AgentStatus>("scan_status");
        if (!active) return;
        setError(false);
        setStatus(next);
        if (next.report) {
          const report = parseReport(JSON.stringify(next.report));
          running.current = false;
          setBusy(false);
          callback.current(report);
          return;
        }
        if (next.phase === "cancelled") {
          // Nothing of the cancelled scan stays: clear the session (the
          // copy and the phone link are already gone) and start over.
          running.current = false;
          await clearSession();
          if (!active) return;
          setBusy(false);
          cancelledCallback.current?.();
          return;
        }
        if (next.phase === "failed") {
          running.current = false;
          setBusy(false);
          if (next.error === "backup_password_required") {
            setEncrypted(true);
            setMethod("usb");
          } else if (!RETRYABLE.has(next.error ?? "")) {
            setSelected(null);
          }
          return;
        }
        timer = setTimeout(poll, 500);
      } catch {
        if (active) {
          setError(true);
          setBusy(false);
          void native("cancel_scan").catch(() => {});
        }
      }
    }
    void poll();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [busy]);
  // An iPhone found while searching is paired at once: it asks for "Trust"
  // and its passcode on that step. Not after a failure until the person
  // tries again, nor for an encrypted backup (its password is given at Start).
  const prepWanted =
    iphoneUsb && consent && !busy && !encrypted && status.phase !== "failed"
      ? (selected?.id ?? null)
      : null;
  useEffect(() => {
    if (preparing.current) {
      // Another phone chosen, or the consent withdrawn: let this one go; the
      // poll below clears its session.
      if (prepWanted !== preparing.current)
        void native("cancel_scan").catch(() => {});
      return;
    }
    if (!prepWanted) return;
    preparing.current = prepWanted;
    void native("start_scan", {
      request: {
        device: "ios",
        consent,
        pcapConsent: false,
        usbId: prepWanted,
        backupPassword: null,
        hold: true,
      },
    })
      .then(() => {
        running.current = true;
        setPrep({
          phase: "acquiring",
          artifacts: 0,
          error: null,
          report: null,
        });
      })
      .catch(() => {
        preparing.current = null;
        setSelected(null);
        setError(true);
      });
  }, [prepWanted, prep === null]);
  // The deep check is chosen on the ready step, once the phone trusts us.
  useEffect(() => {
    if (!prep || !trusted) return;
    void native("prepare_deep_check", { enabled: deepConsent }).catch(() => {});
  }, [deepConsent, trusted]);
  const prepActive = prep !== null && !busy;
  useEffect(() => {
    if (!prepActive) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const next = await native<AgentStatus>("scan_status");
        if (!active) return;
        if (next.phase === "failed" || next.phase === "cancelled") {
          // Nothing of it stays: the copy never started, and the pairing
          // and temporary folder went with the adapter.
          running.current = false;
          await clearSession();
          if (!active) return;
          preparing.current = null;
          setPrep(null);
          if (next.phase === "failed") {
            // Back to the search, with what went wrong and what to check.
            if (next.error === "deep_check_failed") saveDeepConsent(false);
            setSelected(null);
            setStatus(next);
          }
          return;
        }
        setPrep(next);
      } catch {
        // Asked again below.
      }
      if (active) timer = setTimeout(poll, 500);
    }
    void poll();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [prepActive]);
  /** Start the copy of the paired iPhone, observing its network if chosen
   *  on this screen. */
  async function begin() {
    if (lock.current || !prep) return;
    lock.current = true;
    setStarting(true);
    try {
      await native("begin_copy", { captureNetwork: networkConsent });
      preparing.current = null;
      setStatus(prep);
      setPrep(null);
      setBusy(true);
    } catch {
      setError(true);
    } finally {
      setStarting(false);
      lock.current = false;
    }
  }
  /** Forget the native session; it refuses while the scan is still winding
   *  down, so try again for a few seconds. */
  async function choose() {
    setDiscoveryError(null);
    if (lock.current) return;
    lock.current = true;
    try {
      setError(false);
      const value = await native<string | null>("choose_evidence");
      if (value) {
        setEvidence(value);
        setMethod("files");
        setSelected(null);
      }
    } catch {
      setError(true);
    } finally {
      lock.current = false;
    }
  }
  async function find(platform: "auto" | "ios" | "android" = "auto") {
    if (lock.current || !consent) return;
    lock.current = true;
    // Searching again: the last error has done its job.
    dismissErrors();
    setSearchRound((round) => round + 1);
    setFinding(true);
    setSelected(null);
    setError(false);
    setDiscoveryError(null);
    setStatus(READY);
    // Apple's USB service may have been installed since the app opened.
    void showCapabilities();
    try {
      const list = await native<Device[]>("list_devices", {
        device: platform,
        consent,
      });
      setDevices(list);
      setSearched(true);
      // Besides the checks beside the phone, say it at the top.
      if (list.length === 0) toast.error(f.notFoundMessage);
      const allowed = list.filter((d) => d.authorized || d.needsTrust);
      if (allowed.length === 1) {
        setSelected(allowed[0]);
        chooseDevice(allowed[0].platform as "ios" | "android");
      }
    } catch (error_) {
      setDiscoveryError(deviceErrorCode(error_));
      setError(true);
    } finally {
      setFinding(false);
      lock.current = false;
    }
  }
  /** Why a scan could not start, and the way on. */
  function startRefused(error: unknown) {
    const code = error instanceof Error ? error.message : error;
    if (USB_SESSION_OVER.has(String(code))) {
      // Each search opens one session with the phone, and a scan uses it
      // up: the way on is to search again.
      setSelected(null);
      setDevices([]);
      setSearched(false);
      setDiscoveryError("adb_session_expired");
    }
    setError(true);
  }
  async function run() {
    setDiscoveryError(null);
    if (lock.current) return;
    lock.current = true;
    dismissErrors();
    setStarting(true);
    setError(false);
    // The last failure has been read; if this start fails too, it says so.
    if (status.phase === "failed" && !(iphoneUsb && !encrypted))
      setStatus(READY);
    const secret = device === "ios" && encrypted ? password : null;
    setPassword("");
    try {
      await native("start_scan", {
        request: {
          device,
          consent,
          pcapConsent:
            method === "usb" &&
            (device === "ios"
              ? networkConsent
              : !!caps?.androidUsb && androidConnections),
          usbId: method === "usb" ? selected?.id : null,
          backupPassword: secret,
          deepCheck:
            method === "usb" &&
            device === "ios" &&
            !!caps?.iosUsb &&
            deepConsent,
        },
      });
      running.current = true;
      setStatus({
        phase: "acquiring",
        artifacts: 0,
        error: null,
        report: null,
      });
      setBusy(true);
    } catch (error_) {
      startRefused(error_);
    } finally {
      setStarting(false);
      lock.current = false;
    }
  }
  // Android shows "Allow USB debugging?" after it is plugged in. The phone
  // list is read again every 2 s for up to 3 minutes and the phone is
  // selected once it is allowed, so no second search is needed.
  const ANDROID_WAIT = 180_000;
  const androidPending =
    method === "usb" &&
    searched &&
    !finding &&
    !busy &&
    !!caps?.androidUsb &&
    devices.some((d) => d.platform === "android" && !d.authorized && !d.issue);
  useEffect(() => {
    if (!androidPending) {
      setAndroidWait(null);
      return;
    }
    const start = Date.now();
    setNow(start);
    setAndroidWait({ start, timedOut: false });
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      if (!active) return;
      if (Date.now() - start >= ANDROID_WAIT) {
        setAndroidWait({ start, timedOut: true });
        return;
      }
      try {
        // A missing answer is read as no phone, never as a crash.
        const list = (await native<Device[]>("refresh_devices")) ?? [];
        if (!active) return;
        setDevices((previous) => [
          ...previous.filter((d) => d.platform !== "android"),
          ...list,
        ]);
        const allowed = list.filter((d) => d.authorized);
        if (allowed.length === 1) {
          setSelected(allowed[0]);
          chooseDevice("android");
          return;
        }
      } catch {
        // Keep waiting: a missed answer is not a refusal.
      }
      timer = setTimeout(tick, 2000);
    };
    timer = setTimeout(tick, 2000);
    return () => {
      active = false;
      clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [androidPending, searchRound]);
  // A clock for the labelled waiting times.
  useEffect(() => {
    if (!androidWait || androidWait.timedOut) return;
    const clock = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(clock);
  }, [androidWait]);
  const waitLeft = (start: number, total: number) => {
    const seconds = Math.min(
      total / 1000,
      Math.max(0, Math.ceil((start + total - now) / 1000)),
    );
    return a.waitLeft.replace("{t}", clock(seconds));
  };
  // An iPhone is ready once it trusts this computer.
  const ready =
    method === "files"
      ? !!evidence
      : !!selected && (!iphoneUsb || encrypted || trusted);
  const pairing = !!prepWanted && !trusted;
  // Android asks to allow USB debugging on this step, as an iPhone asks for
  // "Trust": the drawn phone shows the same prompt.
  const androidAsking = !!androidWait && !androidWait.timedOut;
  // Searched, and nothing is plugged in: say so in the heading, calmly.
  const missing =
    method === "usb" && searched && !finding && devices.length === 0;
  const unusable =
    method === "usb" &&
    searched &&
    devices.length > 0 &&
    !devices.some((d) => d.authorized || d.needsTrust);
  const failed =
    !busy &&
    ((error && !discoveryError) ||
      status.phase === "failed" ||
      !!discoveryError);
  const trouble = (
    reason: "unplugged" | "locked" | "trust" | "error",
    [title, detail]: [string, string],
  ): PhoneScreen => ({ kind: "problem", reason, title, detail });
  // What the phone itself shows when something went wrong.
  // Quiet checks beside the phone, matched to what went wrong.
  const checkList = (items: string[]) => ({ title: f.checkTitle, items });
  // An iPhone cannot be seen without Apple's USB service on this computer:
  // worth checking when nothing was found or the phone is an iPhone.
  const appleMissing = caps?.appleUsbMissing ?? null;
  const appleService =
    appleMissing === "usbmuxd" ? f.chkUsbmuxd : f.chkAppleDevices;
  const appleCheck =
    appleMissing && (missing || device === "ios") ? appleService : null;
  // The same missing service, explained under the phone choice.
  let capabilityNote = null;
  if (appleMissing === "apple-devices") {
    const [before, after] = f.appleDevicesNote.split("{link}");
    capabilityNote = (
      <p className="capability-note">
        {before}
        <a href={APPLE_DEVICES}>Apple Devices</a>
        {after}
      </p>
    );
  } else if (appleMissing === "usbmuxd") {
    capabilityNote = <p className="capability-note">{f.usbmuxdNote}</p>;
  } else if (caps && !caps.iosUsb) {
    capabilityNote = <p className="capability-note">{c.usbPending}</p>;
  }
  // Android cannot tell the computer that "Cancel" was pressed: the phone
  // stays unauthorized, as if nobody answered. When the wait ends it is
  // shown as the iPhone's refused "Trust": the same phone, checks and note.
  const androidRefused = !!androidWait?.timedOut;
  const checks = androidRefused
    ? checkList([f.chkApprove, f.chkRetry])
    : status.error === "device_disconnected"
      ? checkList([f.chkCable, f.chkPort, f.chkUnlock])
      : status.error === "device_locked"
        ? checkList([f.chkUnlock, f.chkAwake])
        : status.error === "device_not_trusted" ||
            status.error === "device_trust_denied" ||
            status.error === "device_passcode_timeout" ||
            status.error === "device_cancelled"
          ? checkList([f.chkApprove, f.chkRetry])
          : checkList([
              ...(appleCheck ? [appleCheck] : []),
              f.chkCable,
              f.chkUnlock,
              f.chkApprove,
              f.chkRetry,
            ]);
  const problem: PhoneScreen | null = androidRefused
    ? trouble("trust", f.problemTrust)
    : !failed
      ? null
      : discoveryError
        ? trouble("error", f.problemError)
        : status.error === "device_disconnected"
          ? trouble("unplugged", f.problemUnplugged)
          : status.error === "device_locked"
            ? trouble("locked", f.problemLocked)
            : status.error === "device_not_trusted" ||
                status.error === "device_trust_denied" ||
                status.error === "device_passcode_timeout" ||
                status.error === "device_cancelled"
              ? trouble("trust", f.problemTrust)
              : trouble("error", f.problemError);
  const disconnected =
    selected?.platform === "android"
      ? a.androidDisconnected
      : a.deviceDisconnected;
  // Failures the person can act on get their own sentence.
  const failureMessage = (code?: string | null) =>
    code === "backup_password_required"
      ? c.backupPasswordNeeded
      : code === "insufficient_disk_space" || code === "evidence_snapshot_limit"
        ? c.diskSpaceNeeded
        : code === "device_locked"
          ? a.deviceLocked
          : code === "device_disconnected"
            ? disconnected
            : code === "device_not_trusted"
              ? a.deviceNotTrusted
              : code === "device_trust_denied"
                ? a.deviceTrustDenied
                : code === "device_passcode_timeout"
                  ? a.devicePasscodeTimeout
                  : code === "device_cancelled"
                    ? a.deviceCancelled
                    : code === "deep_check_failed"
                      ? f.deepFailed
                      : code?.startsWith("backup_")
                        ? a.backupError
                        : failureText(code);
  const failureMessages = new Map([
    ["android_usb_not_exclusive", detectionCopy.exclusive],
    ["device_not_authorized", a.failNotAuthorized],
    ["adb_session_expired", a.failAdbExpired],
    ["adb_session_required", a.failAdbExpired],
    ["acquisition_failed", a.failCopy],
    ["acquisition_incomplete", a.failCopy],
    ["scan_running", a.failBusy],
    ["ios_transport_unavailable", a.failAppleUsb],
    ["ios_discovery_timeout", a.failIphoneMissing],
    ["ios_startup_timeout", a.failIosStart],
    ["adb_server_timeout", a.failAdbStart],
    ["adb_server_failed", a.failAdbStart],
    ["adb_port_unavailable", a.failAdbStart],
  ]);
  const failureText = (code?: string | null) => {
    const known = code ? failureMessages.get(code) : undefined;
    if (known) return known;
    return code?.startsWith("engine_") ? a.enginesMissing : a.error;
  };
  const canStart =
    !!caps &&
    consent &&
    ready &&
    (!encrypted || !!password) &&
    !starting &&
    // A paired iPhone; with the deep check chosen, once the phone confirms it.
    (!iphoneUsb ||
      encrypted ||
      (trusted && (!deepConsent || prep?.phase === "deep_ready")));
  const consentControl = (
    <label className="consent compact-consent">
      <input
        type="checkbox"
        checked={consent}
        disabled={finding || starting}
        onChange={(e) => {
          setConsent(e.target.checked);
          if (!e.target.checked) setSelected(null);
        }}
      />
      <span>{a.consent}</span>
    </label>
  );
  // What a failed phone search says, by the reason the app gave.
  const discoveryMessage = (code: string) => {
    if (code === "consent_required") return detectionCopy.consent;
    if (code === "android_usb_permission") return detectionCopy.permission;
    if (code === "android_adb_busy") return detectionCopy.adbBusy;
    if (code === "android_usb_not_exclusive") return detectionCopy.exclusive;
    const explained = [
      "ios_transport_unavailable",
      "scan_running",
      "adb_session_expired",
    ];
    if (explained.includes(code) || code.startsWith("engine_"))
      return failureText(code);
    return detectionCopy.failed;
  };
  const alerts = !busy && (
    <>
      {discoveryError && error && !busy && (
        <Notice stays message={discoveryMessage(discoveryError)}>
          <div className="device-options">
            {(["ios", "android"] as const).map((platform) => (
              <button
                key={platform}
                disabled={finding || !consent}
                onClick={() => void find(platform)}
              >
                <DeviceIcon device={platform} size={18} />
                {detectionCopy[platform]}
              </button>
            ))}
          </div>
        </Notice>
      )}
      {((error && !busy && !discoveryError) || status.phase === "failed") && (
        <>
          <Notice stays message={failureMessage(status.error)} />
          {status.phase === "failed" &&
            RETRYABLE.has(status.error ?? "") &&
            selected && (
              <button
                className="quiet-action retry-scan"
                disabled={starting || !consent}
                onClick={() => {
                  dismissErrors();
                  if (iphoneUsb && !encrypted)
                    // Paired again, then the ready step.
                    setStatus(READY);
                  else if (selected.platform === "android")
                    // The scan used up the session with the phone.
                    void find("android");
                  else void run();
                }}
              >
                {f.tryAgain}
              </button>
            )}
        </>
      )}
    </>
  );
  // The same optional checks, in the same form, for both phones. Each one
  // only when this app version does it.
  const options =
    selected?.platform === "ios"
      ? [
          {
            id: "network",
            title: f.optionNetwork,
            help: f.optionNetworkIos,
            checked: networkConsent,
            set: setNetworkConsent,
          },
          ...(caps?.iosUsb
            ? [
                {
                  id: "deep",
                  title: f.optionDeep,
                  help: f.optionDeepHelp,
                  checked: deepConsent,
                  set: saveDeepConsent,
                },
              ]
            : []),
        ]
      : selected?.platform === "android" && caps?.androidUsb
        ? [
            {
              id: "network",
              title: f.optionNetwork,
              help: f.optionNetworkAndroid,
              checked: androidConnections,
              set: setAndroidConnections,
            },
          ]
        : [];
  return (
    <section
      className={`desktop-flow ${busy ? "is-running" : ""}`}
      aria-labelledby="scanner-heading"
    >
      {busy ? (
        <ScanProgress
          status={status}
          a={a}
          t={t}
          encrypted={encrypted}
          network={method === "usb" && device === "ios" && networkConsent}
          connections={
            method === "usb" &&
            device === "android" &&
            !!caps?.androidUsb &&
            androidConnections
          }
          rules={caps?.rules}
          ios={method === "usb" && device === "ios"}
          onCancel={() =>
            void native("cancel_scan").catch(() => setError(true))
          }
        />
      ) : (
        <>
          {(() => {
            const shown =
              selected ?? (devices.length === 1 ? devices[0] : null);
            const platform = shown?.platform === "android" ? "android" : "ios";
            return (
              <PhoneStage
                language={language}
                platform={shown || problem ? platform : "auto"}
                cable={missing ? "unplugged" : undefined}
                facts={
                  shown && !problem
                    ? {
                        device: platform,
                        title:
                          shown.name ||
                          (platform === "ios" ? "iPhone" : "Android"),
                        // While either phone shows its prompt, the same
                        // line says what it waits for.
                        detail:
                          prep?.phase === "awaiting_trust" || androidAsking
                            ? f.problemTrust[1]
                            : shown.authorized || trusted
                              ? f.viaUsb
                              : f.bannerUnlock,
                        items: [
                          { value: shown.id.slice(0, 18), label: f.deviceId },
                        ],
                      }
                    : undefined
                }
                checks={
                  // Not while an Android phone is still asking to allow USB
                  // debugging: it shows that prompt instead.
                  failed || missing || (unusable && !androidAsking)
                    ? checks
                    : undefined
                }
                attention={
                  prep?.phase === "awaiting_trust" ||
                  androidAsking ||
                  (!!shown &&
                    !shown.authorized &&
                    !!shown.needsTrust &&
                    !trusted)
                }
                network={
                  // Its connections will be observed: on either phone.
                  ready &&
                  !problem &&
                  method === "usb" &&
                  (selected?.platform === "ios"
                    ? networkConsent
                    : !!caps?.androidUsb && androidConnections)
                }
                press={
                  // The three buttons light up while the phone waits for them.
                  deepChosen && prep?.phase === "deep_wait" && !prepConfirmed
                }
                screen={
                  problem ??
                  (androidAsking
                    ? {
                        kind: "usb-debug",
                        title: f.usbDebugTitle,
                        body: f.usbDebugBody,
                        always: f.usbDebugAlways,
                        cancel: f.usbDebugCancel,
                        allow: f.usbDebugAllow,
                      }
                    : prep?.phase === "awaiting_trust"
                      ? {
                          kind: "trust",
                          title: a.phoneTrustTitle,
                          no: a.phoneTrustNo,
                          yes: a.phoneTrustYes,
                        }
                      : prepConfirmed
                        ? { kind: "confirmed", title: f.deepConfirmedTitle }
                        : deepChosen && prep?.phase === "deep_wait"
                          ? { kind: "lock", subtitle: f.deepWaitTitle }
                          : shown
                            ? {
                                kind: "device",
                                platform,
                                name:
                                  shown.name ||
                                  (platform === "ios" ? "iPhone" : "Android"),
                                status: ready ? f.bannerReady : f.bannerUnlock,
                                ready,
                              }
                            : {
                                kind: "guide",
                                trust: {
                                  title: a.phoneTrustTitle,
                                  body: f.trustBody,
                                  no: a.phoneTrustNo,
                                  yes: a.phoneTrustYes,
                                },
                                dev: {
                                  title: f.devTitle,
                                  main: f.devMain,
                                  section: f.devSection,
                                  usb: f.devUsb,
                                  hint: f.devUsbHint,
                                },
                                aside: {
                                  ios: f.asideIos,
                                  android: f.asideAndroid,
                                },
                              })
                }
              />
            );
          })()}
          <div className="console-copy" ref={glide}>
            <ol className="process-steps" aria-label={a.progress}>
              {[a.stepConnect, a.stepExtract, a.stepAnalyze, a.stepReport].map(
                (name, position) => (
                  <li
                    key={name}
                    className={position === 0 ? "current" : ""}
                    aria-current={position === 0 ? "step" : undefined}
                  >
                    <span>{name}</span>
                  </li>
                ),
              )}
            </ol>
            {(() => {
              let title = c.connectTitle;
              if (missing) title = f.notFoundTitle;
              if (ready) title = f.readyTitle;
              // A new title arrives; the same title stays put.
              return (
                <h1 id="scanner-heading" key={title}>
                  {title}
                </h1>
              );
            })()}
            {(() => {
              const intro = !ready
                ? missing
                  ? f.notFoundHelp
                  : f.connectHelp
                : device === "android"
                  ? f.readyAndroid
                  : f.readyIos;
              // A new line arrives; the same line stays put.
              return (
                <p className="flow-intro lede" key={intro}>
                  {intro}
                </p>
              );
            })()}
            {method === "usb" ? (
              <>
                {devices.length > 1 && (
                  <div className="connected-devices">
                    {devices.map((d) => (
                      <button
                        key={d.platform + d.id}
                        disabled={!(d.authorized || d.needsTrust) || starting}
                        aria-pressed={
                          selected?.id === d.id &&
                          selected?.platform === d.platform
                        }
                        onClick={() => {
                          setSelected(d);
                          chooseDevice(d.platform as "ios" | "android");
                        }}
                      >
                        <DeviceIcon
                          device={d.platform === "ios" ? "ios" : "android"}
                          size={19}
                        />
                        <span>
                          {d.name ||
                            (d.platform === "ios" ? "iPhone" : "Android")}
                          <small>{d.id}</small>
                        </span>
                        {!d.authorized && <small>{a.unlock}</small>}
                      </button>
                    ))}
                  </div>
                )}
                {/* The drawn phone marks the button to press; said aloud only. */}
                {pairing && (
                  <output className="visually-hidden">
                    {prep?.phase === "awaiting_trust"
                      ? f.deepTrustHint
                      : f.pairingHint}
                  </output>
                )}
                {androidWait && !androidWait.timedOut ? (
                  <output className="visually-hidden">
                    {a.androidAllow}{" "}
                    <span className="wait-left">
                      {waitLeft(androidWait.start, ANDROID_WAIT)}
                    </span>
                  </output>
                ) : androidWait?.timedOut ? (
                  // "Find my phone" below asks again.
                  <Notice message={a.androidAllowTimeout} />
                ) : (
                  searched &&
                  devices.length > 0 &&
                  !devices.some((d) => d.authorized || d.needsTrust) && (
                    <p
                      role="status"
                      className="flow-note" /* NOSONAR: styled paragraph */
                    >
                      {a.unlock}
                    </p>
                  )
                )}
                {missing && (
                  <output className="visually-hidden">
                    {f.notFoundTitle}. {f.notFoundHelp}
                  </output>
                )}
                {capabilityNote}
              </>
            ) : (
              <div className="evidence-setup">
                <div className="device-options">
                  {(["ios", "android"] as const).map((d) => (
                    <button
                      key={d}
                      aria-pressed={device === d}
                      disabled={starting}
                      onClick={() => {
                        chooseDevice(d);
                        setEncrypted(false);
                        setPassword("");
                      }}
                    >
                      <DeviceIcon device={d} size={20} />
                      {d === "ios" ? "iPhone" : "Android"}
                    </button>
                  ))}
                </div>
                <button
                  className="evidence-selection"
                  disabled={starting}
                  onClick={choose}
                >
                  <FolderOpen size={18} />
                  {evidence || a.evidence}
                </button>
              </div>
            )}
            {device === "ios" &&
              caps?.mvtIos &&
              (method === "files" || encrypted) && (
                <>
                  <label className="consent">
                    <input
                      type="checkbox"
                      checked={encrypted}
                      disabled={starting}
                      onChange={(e) => {
                        setEncrypted(e.target.checked);
                        setPassword("");
                      }}
                    />
                    {a.encryptedBackup}
                  </label>
                  {encrypted && (
                    <label className="field">
                      {a.backupPassword}
                      <input
                        type="password"
                        autoComplete="off"
                        maxLength={1024}
                        value={password}
                        disabled={starting}
                        onChange={(e) => setPassword(e.target.value)}
                      />
                      <small>{a.passwordHelp}</small>
                    </label>
                  )}
                </>
              )}
            {method === "usb" && ready && options.length > 0 && (
              <div
                className="scan-options"
                role="group" // NOSONAR: a styled list of options
                aria-label={f.optionsLabel}
              >
                {options.map((option) => (
                  <label className="scan-option" key={option.id}>
                    <input
                      type="checkbox"
                      checked={option.checked}
                      disabled={starting}
                      onChange={(event) => option.set(event.target.checked)}
                    />
                    <span className="scan-option-text">
                      <b>
                        <span className="scan-option-title">
                          {option.title}
                        </span>
                        <span className="scan-option-badge">
                          {f.recommended}
                        </span>
                      </b>
                      {/* Once chosen, the deep check's line becomes its steps. */}
                      {!(option.id === "deep" && option.checked) && (
                        <small>{option.help}</small>
                      )}
                      {option.id === "deep" && option.checked && (
                        <span
                          className={`scan-option-steps ${prepConfirmed ? "is-ready" : ""}`}
                          role="status" // NOSONAR: styled steps inside a label
                        >
                          <span>{deepHint(f, prepConfirmed, prep)}</span>
                        </span>
                      )}
                    </span>
                  </label>
                ))}
              </div>
            )}
            <div className="flow-action">
              {/* Asked once, before the search; not again for the same phone. */}
              {(!ready || !consent || method === "files") && consentControl}
              {ready ? (
                <button
                  className="primary"
                  disabled={!canStart}
                  onClick={() => void (iphoneUsb && prep ? begin() : run())}
                >
                  {starting && (
                    <LoaderCircle
                      size={18}
                      className="busy-icon"
                      aria-hidden="true"
                    />
                  )}
                  {method === "files" ? a.run : c.analyze}
                </button>
              ) : (
                <button
                  className="primary"
                  disabled={
                    !consent ||
                    finding ||
                    // Waiting for the phone's own prompt, on either phone.
                    pairing ||
                    androidAsking ||
                    (!!caps && !caps.androidUsb && !caps.iosUsb)
                  }
                  onClick={() => void find()}
                >
                  {(finding || pairing || androidAsking) && (
                    <LoaderCircle
                      size={18}
                      className="busy-icon"
                      aria-hidden="true"
                    />
                  )}
                  {missing ? f.searchAgain : c.detect}
                </button>
              )}
            </div>
            {/* The spinning button says it is searching; said aloud too. */}
            {finding && (
              <output className="visually-hidden">{f.searchingHint}</output>
            )}
            {caps && method !== "files" && !caps.androidUsb && !caps.iosUsb && (
              <Notice stays message={a.enginesMissing} />
            )}
            {caps &&
              method === "files" &&
              !(device === "ios" ? caps.mvtIos : caps.mvtAndroid) && (
                <p className="capability-note">{a.noEngines}</p>
              )}
            {!caps && !capError && (
              <output className="visually-hidden">{c.loading}</output>
            )}
            {capError && (
              <Notice stays message={a.capError}>
                <button
                  className="quiet-action"
                  onClick={() => {
                    dismissErrors();
                    setCapError(false);
                    void refresh();
                  }}
                >
                  {c.retry}
                </button>
              </Notice>
            )}
            {alerts}
          </div>
        </>
      )}
    </section>
  );
}
