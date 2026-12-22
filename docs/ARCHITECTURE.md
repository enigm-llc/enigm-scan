# Architecture

Enigm Scan is a desktop app built with [Tauri](https://tauri.app). Its window
shows a React interface; everything that touches the phone or the disk runs in
Rust and in a few pinned helper programs (the engines). The website at
scan.enigm.io is the same React code in a smaller role: it explains the
project and offers the downloads. It never talks to the app.

```
┌──────────────── desktop app ─────────────────┐
│ interface (src/, src/desktop/)                │
│        │ Tauri commands (fixed list)          │
│ src-tauri ── commands, menu, file choosers    │
│        │                                      │
│ agent/runtime ── engines, phone, temp folders │
│        │                                      │
│ agent/core ── indicators, parsers, behaviour  │
└──────────────────────────────────────────────┘
        │ subprocesses, hash-checked
   ios-usb (pymobiledevice3) · mvt-engine (MVT) · adb (macOS, Linux)
```

## The interface

`src/desktop/DesktopApp.tsx` is the app's shell: one screen at a time
(connect, options, copy and analysis, report), with no page chrome; the app
follows the system's language and appearance. On macOS the app menu lives in
the system's menu bar (`src-tauri/src/menu.rs`: About with the icon and
version, Help, Quit); Windows and Linux draw menus inside the window, so the
app sets none there and Ctrl+Q quits. Closing the window or quitting deletes
the report and the temporary copy (or stops a running scan), then shows the
Enigm invitation (`src/desktop/ClosePromo.tsx`) before the app exits. The
screens live in `src/components/`. They call the native side only through
`native()` in `src/core/agent.ts`, which maps to a fixed list of Tauri
commands; none of them accepts a path, URL or command line from the
interface. Links open in the system browser, never inside the window, and only
for `https` addresses.

Reports are validated at the boundary (`src/core/report.ts`) and kept in
memory. The PDF is rendered locally with jsPDF.

## Scanning a phone

`src-tauri/src/main.rs` runs one scan at a time on a background thread:

1. **Consent.** Before the app looks for a phone, the person confirms that
   it is theirs or that they have the owner's permission; the native side
   refuses to search or scan without it. Watching the phone's connections is
   a separate option the person ticks.
2. **Discovery.** iPhones are listed through the iOS adapter (Apple's USB
   service). On macOS and Linux, Android phones are listed through a private
   adb server started for the session, on a socket file in a folder only this
   user can open, with network discovery turned off. On Windows, where adb
   could only listen on a loopback port, the app speaks adb's protocol itself
   over the phone's ADB USB interface, which it opens for itself alone and holds
   for the whole session; no local adb listener is started
   (`agent/runtime/src/adb_direct`). Each phone is approved on this step:
   Android asks to allow USB debugging, and an iPhone found is paired at once,
   so it asks for "Trust" and its passcode here. The paired session then waits
   for Start on the ready step.
3. **Copy.** An iPhone is backed up over USB into a private temporary folder.
   Photos and videos from the personal library are skipped as they arrive; the
   rest of the backup, including its manifest, is kept. "Trust" creates a
   pairing that stays in memory and is revoked at the end, or when the
   person leaves the step without starting. An Android phone
   produces a bug report, and the app reads its installed apps, granted
   permissions and special access with read-only `adb shell` commands. The
   APK of each app that did not come from a store or the system image (at
   most 60, 2 GiB in all) is copied with `adb pull`, its signing certificates
   read (`agent/core/src/apk.rs`) and the copy deleted at once.
4. **Deep check (iPhone, optional).** Ticking it on the ready step asks the
   owner to start a sysdiagnose with the phone's buttons. "Start scan" stays
   disabled until the phone confirms it; unticking it enables Start again.
   Without the deep check, the scan starts at once. The shutdown log, the
   process list and the system log (`system_logs.logarchive`) of the
   sysdiagnose and the crash reports are read after the copy. Of the system
   log, `agent/core/src/unified.rs` keeps only which programs ran, from where
   and when (bounded to eight minutes), and the log is deleted once read.
5. **Analysis.** MVT runs offline over the copy, and Enigm's own analysis in
   `agent/core` matches indicators, looks for spyware behaviour and rebuilt
   apps on Android, suspicious process locations on iPhone, whether the
   system is behind on security updates (`platform.rs`), look-alike links in messages
   and browsing history, and hosts on services spyware reports to
   (`infrastructure.rs`: data collection services, tunnels used for web
   traffic, and dynamic DNS names checked in with at a steady pace).
6. **Cleanup.** The scan folder is kept out of backups and search indexes
   from the moment it is created (`session::keep_private`). The copy of the
   phone is deleted as soon as every analysis has read it, the network
   capture once it has been analysed (`session::discard`), and the folder
   when the scan ends; the report says whether that succeeded.

Every engine is a fixed program in `src-tauri/resources/engines`. Before each
run, `agent/runtime/src/engines.rs` checks it (or, for folder engines, every
file in it) against the SHA-256 hashes compiled into the app. Engines get
fixed arguments, a scrubbed environment and a private home folder; their
output is bounded and they are stopped with their whole process tree on
cancel.

Engines also run confined (`agent/runtime/src/confine.rs`), because a
backup or a bug report may be built to exploit a parser. Each reads only its
own files and the system's, writes only inside the scan folder, and reaches
only the network its job needs:

| Engine                            | Network                                          |
| --------------------------------- | ------------------------------------------------ |
| MVT (analysis, backup decryption) | none, local sockets included                     |
| iPhone transport                  | Apple's USB multiplexer (a local socket), no TCP |
| adb server (macOS, Linux)         | USB devices and local sockets, no TCP            |
| adb commands (macOS, Linux)       | local sockets, to reach that server; no TCP      |

On Linux this is Landlock (files, TCP ports, abstract sockets and signals)
and a seccomp filter on socket creation, connection and io_uring, set up
before the fork so the child only makes system calls between fork and exec.
On macOS each engine starts through `sandbox-exec` with a profile written for
its policy; programs it starts stay in the same sandbox. Where the system
lacks them, engines run as before and the report's "Engine isolation" check
says so. On Windows MVT runs in an AppContainer with no capability: no
network, and of the person's files only the scan folder, which the container
is granted as soon as it is created (`agent/runtime/src/windows_container.rs`;
a drive or a folder holding the profile is never granted). The iPhone
transport runs outside it, as an AppContainer cannot reach Apple's mobile
device service; the report says so. Android is read by the app itself over
USB: it opens the phone's adb interface without sharing, checks before every
command that a second open is refused while it holds it (a sharing conflict;
with the WinUSB driver Windows itself installs, "access denied" also for an
open that asks for no access, which only a handle already open explains),
and loads the system
libraries it needs only from System32. Only a phone on the WinUSB driver
Windows installs by itself (`winusb.inf`) is opened; a phone on any other
driver is not used. The Windows package carries no adb program.

The portable package's self-check (`--portable-self-check`, run by CI on each
platform) starts every engine once under its policy with a command that reads
nothing from a phone, so a policy that stops an engine fails the build.

The app holds a lock inside each temporary folder it creates (the browser
profile of its window, the scan folder, the adb home). If the app is killed,
the next start finds those folders unlocked and removes them.

## Indicators

The indicator bundle is signed with an Ed25519 key kept offline by the
maintainers (see `intelligence/README.md`). The app embeds the public keys it
trusts (`trusted-keys.bin`, more than one while the key changes), a minimum
version and a copy of the bundle. At start it downloads the newest
bundle (`intelligence-v3.json`) from scan.enigm.io, with short timeouts and no
redirects, and accepts
it only if the signature is valid, the bundle has not expired (bundles last at
most 90 days) and its version is not older than the one it already has. No
phone data is sent with the request.

A match means a known indicator was found, which needs to be interpreted; a
clean result means none of the known signs were found. The report says both
in plain words. Severity and confidence follow the kind of evidence and its
age (see [DETECTION.md](DETECTION.md)): exact traces such as file hashes and
signing certificates are high, domains and above all IP addresses lose
confidence as they age, and old ones are points to review with their date.

## New versions

At start the app also reads the version published in
`https://scan.enigm.io/downloads/manifest.json`. When it is newer, the app
shows it in place of the welcome screen (`src/desktop/UpdateAvailable.tsx`)
with a button to the download page. It never downloads or installs anything
itself.

## Release packages

The packages are built by the **Build desktop app** workflow, started by
hand. Before the app is compiled, a release build signs the engines (Developer
ID on macOS, Artifact Signing on Windows) and records their new hashes, so the
catalog compiled into the app describes the signed files. The Mac app and its
disk image are then signed, notarized by Apple and checked with Gatekeeper;
the Windows executable is signed and every signature is checked. The keys
stay in protected GitHub environments and with Apple and Microsoft; see
[RELEASE.md](RELEASE.md).

## Network check

On iPhone the optional check captures the phone's own traffic through its USB
packet service for at least 120 seconds and, while the copy runs, up to 2
hours (at most 256 MiB: each packet keeps only its headers and what the
analysis reads, never the content). If the phone ends the capture early it is started
again, and the report says how long it lasted and why it ended, and whether
the phone sent anything at all: one without a connection sends nothing, and
the report says the network could not be checked. The analysis
reads the addresses, the DNS questions and answers, the server names that
encrypted connections announce in their TLS Client Hello and the hosts of
unencrypted HTTP requests, and compares them with the signed indicators. It
also marks as a point to review an address contacted again and again at a
steady pace without ever being looked up by name, and says when encrypted DNS
or iCloud Private Relay hide the lookups.

On Android, which does not allow capturing traffic without root, the app reads
the open connections where the system still allows it, and the network usage
statistics: apps installed outside the stores, or acting like spyware, that
send a lot of data in the background are points to review.

There is no interception, no certificate installed and no decryption.

## The website and the download server

`site/` is the website: home and downloads, built by
`scripts/build-site.mjs`. `worker/` serves it on Cloudflare Workers, together with the published packages, which
come from a private storage bucket and are listed with their size and SHA-256
in `releases/manifest.json`. Only files listed there can be downloaded. The
worker keeps anonymous counts described in [STATISTICS.md](STATISTICS.md).

## What the tests cover

Unit and integration tests cover the parsers, the indicator verification, the
engine checks, the process handling and the interface. A detection corpus
(`agent/core/tests/corpus/`, described in [DETECTION.md](DETECTION.md)) runs
whole cases through the analysis with the shipped indicators: phones with
known spyware must give their detections, ordinary phones no finding. None of
this proves that a given phone model works or measures how much spyware is
detected on real phones; those depend on real devices and real samples.
