//! iPhone process traces outside the backup: crash reports and the
//! `shutdown.log` of a sysdiagnose, read over USB by the iOS adapter.
//!
//! - `shutdown.log` lists the processes that were still running and delayed
//!   each reboot. Kaspersky found Pegasus this way ("iShutdown", 2024): its
//!   processes ran from `/private/var/db/` and `/private/var/tmp/`, folders no
//!   legitimate executable runs from. The log keeps the history of many
//!   reboots, so a past infection can remain visible.
//! - Crash reports name the executable path of the process that crashed, so
//!   the same location test applies, and repeated crashes of the services that
//!   parse incoming iMessages are the surface of zero-click exploits
//!   (FORCEDENTRY, BLASTPASS).
//!
//! Process names and paths are also matched against the signed indicators.
use crate::{
    model::{bounded, Finding, Report},
    rules::{Kind, VerifiedRules},
    scan::Matches,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    path::Path,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const MAX_REPORTS: usize = 3000;
const MAX_REPORT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SHUTDOWN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SHUTDOWN_ENTRIES: usize = 50_000;

/// A process that delayed a reboot, from `shutdown.log`.
#[derive(Debug, Clone, PartialEq)]
pub struct ShutdownEntry {
    pub path: String,
    /// Unix time of the reboot (`SIGTERM` line), when present.
    pub at: Option<i64>,
}
/// `remaining client pid: N (/path)` lines grouped by the following
/// `SIGTERM: [unix time]` line, as MVT's shutdown log module does.
pub fn parse_shutdown_log(text: &str) -> (Vec<ShutdownEntry>, usize) {
    let mut entries = Vec::new();
    let mut pending = Vec::new();
    let mut pending_paths = HashSet::new();
    let mut reboots = 0;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("remaining client pid:") {
            // `)` before `(` in a damaged line must not split the text backwards.
            if let Some((open, close)) = rest
                .find('(')
                .zip(rest.rfind(')'))
                .filter(|(open, close)| open < close)
            {
                let pid = rest[..open].trim();
                let path = rest[open + 1..close].trim();
                if path.starts_with('/') && path.len() <= 1024 && !kernel(pid, path) {
                    let path = without_image_uuid(path);
                    let remaining = MAX_SHUTDOWN_ENTRIES.saturating_sub(entries.len());
                    if pending.len() < remaining && pending_paths.insert(path) {
                        pending.push(path);
                    }
                }
            }
        } else if let Some(rest) = line.strip_prefix("SIGTERM:") {
            reboots += 1;
            let at = rest
                .trim()
                .trim_start_matches('[')
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|n| n.parse::<i64>().ok())
                .filter(|t| (946_684_800..4_102_444_800).contains(t));
            for path in pending.drain(..) {
                entries.push(ShutdownEntry {
                    path: path.to_string(),
                    at,
                });
            }
            pending_paths.clear();
        }
    }
    // Processes listed after the last reboot record (log cut short).
    for path in pending {
        entries.push(ShutdownEntry {
            path: path.to_string(),
            at: None,
        });
    }
    (entries, reboots)
}

/// What a crash report says about the process that crashed.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Crash {
    pub name: String,
    pub path: Option<String>,
    pub at: Option<String>,
    /// The crash was a pointer authentication failure: the process followed
    /// a forged or corrupted code pointer, as a failed exploit does.
    pub pointer_authentication: bool,
}
#[derive(Deserialize)]
struct IpsHeader {
    #[serde(default)]
    bug_type: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    app_name: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IpsBody {
    #[serde(default)]
    proc_path: Option<String>,
    #[serde(default)]
    proc_name: Option<String>,
    #[serde(default)]
    exception: Option<IpsException>,
}
#[derive(Deserialize)]
struct IpsException {
    #[serde(default)]
    subtype: Option<String>,
}
/// `2026-11-20 10:10:10.00 +0100` → RFC 3339.
fn ips_time(value: &str) -> Option<String> {
    let (date_time, offset) = value.trim().rsplit_once(' ')?;
    let (date, clock) = date_time.split_once(' ')?;
    if offset.len() != 5 || !offset.starts_with(['+', '-']) {
        return None;
    }
    let candidate = format!("{date}T{clock}{}:{}", &offset[..3], &offset[3..]);
    OffsetDateTime::parse(&candidate, &Rfc3339)
        .ok()
        .map(|_| candidate)
}
/// Crash reports in the JSON `.ips` format (a header line, then the body) or
/// the older text format (`Process:` and `Path:` lines). Reports that are not
/// crashes of a process (jetsam, analytics) return `None`.
pub fn parse_crash_report(text: &str) -> Option<Crash> {
    let (first, rest) = text.split_once('\n').unwrap_or((text, ""));
    if let Ok(header) = serde_json::from_str::<IpsHeader>(first.trim()) {
        // 309: crash; 109/385: older crash types; 288 is a hang (stackshot).
        if !matches!(
            header.bug_type.as_deref(),
            Some("309") | Some("109") | Some("385")
        ) {
            return None;
        }
        let body: Option<IpsBody> = serde_json::from_str(rest.trim()).ok();
        let name = body
            .as_ref()
            .and_then(|b| b.proc_name.clone())
            .or(header.name)
            .or(header.app_name)?;
        let pointer_authentication = body
            .as_ref()
            .and_then(|b| b.exception.as_ref())
            .and_then(|e| e.subtype.as_deref())
            .is_some_and(|s| s.contains("pointer authentication failure"));
        return Some(Crash {
            name: bounded(&name, 200),
            path: body
                .and_then(|b| b.proc_path)
                .filter(|p| p.starts_with('/'))
                .map(|p| bounded(&p, 1024)),
            at: header.timestamp.as_deref().and_then(ips_time),
            pointer_authentication,
        });
    }
    let field = |key: &str| {
        text.lines()
            .take(80)
            .find_map(|l| l.strip_prefix(key))
            .map(|v| v.trim().to_string())
    };
    let name = field("Process:")?
        .split(" [")
        .next()
        .unwrap_or("")
        .to_string();
    (!name.is_empty()).then(|| Crash {
        name: bounded(&name, 200),
        path: field("Path:").filter(|p| p.starts_with('/')),
        at: None,
        pointer_authentication: text.contains("possible pointer authentication failure"),
    })
}

/// The program an iOS report on use of the processor, memory or disk is
/// about: a header line in JSON, then `Command:` and `Path:` lines. It did
/// not crash, but it ran, and the report says from where.
pub fn parse_resource_report(text: &str) -> Option<Crash> {
    let (first, rest) = text.split_once('\n')?;
    let header = serde_json::from_str::<IpsHeader>(first.trim()).ok()?;
    let field = |key: &str| {
        rest.lines()
            .take(80)
            .find_map(|l| l.strip_prefix(key))
            .map(|v| bounded(v.trim(), 1024))
    };
    let path = field("Path:").filter(|p| p.starts_with('/'))?;
    let name = field("Command:")
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| path.rsplit('/').next().unwrap_or_default().to_string());
    Some(Crash {
        name: bounded(&name, 200),
        path: Some(path),
        at: header.timestamp.as_deref().and_then(ips_time),
        pointer_authentication: false,
    })
}

/// Where an executable lives, judged by its folder.
#[derive(Debug, PartialEq, Eq)]
pub enum Location {
    /// The system, the developer image or an installed app.
    Expected,
    /// A folder no legitimate executable runs from (with a description).
    Suspicious(&'static str),
    /// A jailbreak's own folders: the iPhone's protections are off.
    Jailbreak,
    Unrecognised,
}
/// Where jailbreaks install their programs: rootless jailbreaks under a
/// `jb-` folder of the preboot volume (reached as `/var/jb`), rootful ones
/// as apps and a code injection framework.
const JAILBREAK: &[&str] = &[
    "/var/jb/",
    "/private/var/jb/",
    "/Applications/Cydia.app/",
    "/Applications/Sileo.app/",
    "/Applications/Zebra.app/",
    "/Library/MobileSubstrate/",
    "/Library/TweakInject/",
    "/Library/Frameworks/CydiaSubstrate.framework/",
    "/Library/PreferenceLoader/",
    "/usr/lib/TweakInject/",
    "/usr/lib/substitute",
    "/usr/lib/libsubstrate",
    "/usr/lib/libhooker",
    "/usr/lib/ellekit",
];
const EXPECTED: &[&str] = &[
    "/System/",
    "/usr/",
    "/sbin/",
    "/bin/",
    "/Applications/",
    "/Developer/",
    "/private/preboot/",
    "/private/var/run/com.apple.security.cryptexd/",
    "/private/var/containers/Bundle/",
    "/var/containers/Bundle/",
    "/private/var/staged_system_apps/",
    "/var/staged_system_apps/",
    // Apple's signed downloadable components, such as the update service
    // that runs during an iOS update.
    "/private/var/MobileAsset/",
    "/var/MobileAsset/",
    "/private/var/MobileSoftwareUpdate/",
];
const SUSPICIOUS: &[(&str, &str)] = &[
    ("/private/var/db/", "a system database folder"),
    ("/var/db/", "a system database folder"),
    ("/private/var/tmp/", "a temporary folder"),
    ("/var/tmp/", "a temporary folder"),
    ("/private/tmp/", "a temporary folder"),
    ("/tmp/", "a temporary folder"),
    ("/private/var/root/", "the system administrator's folder"),
    ("/var/root/", "the system administrator's folder"),
    ("/private/var/mobile/", "the user's data folder"),
    ("/var/mobile/", "the user's data folder"),
    ("/private/var/containers/Data/", "an app's data folder"),
    ("/var/containers/Data/", "an app's data folder"),
    ("/private/var/containers/Shared/", "a shared data folder"),
    ("/var/containers/Shared/", "a shared data folder"),
];
/// How shutdown.log names the kernel itself: process 0, shown as `/kernel/`
/// and the kernel's UUID. It is not a program in a folder. Only that exact
/// pairing is the kernel; any other process with such a path is reported.
fn kernel(pid: &str, path: &str) -> bool {
    pid == "0" && kernel_path(path)
}
fn kernel_path(path: &str) -> bool {
    path.strip_prefix("/kernel/").is_some_and(uuid)
}
pub(crate) fn is_uuid(id: &str) -> bool {
    uuid(id)
}
fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.char_indices().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}
/// iOS 27 follows each executable's path with the UUID of its binary
/// (`/usr/libexec/remoted/45B145AB-…`): the program is the path before it.
fn without_image_uuid(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((executable, id)) if executable.len() > 1 && uuid(id) => executable,
        _ => path,
    }
}
/// Where launchd stages the XPC services Apple delivers outside the system
/// volume, such as the service that prepares iOS updates: a numbered bundle
/// (`exec/16777222.111202533.xpc/`) holding Apple's program
/// (`com.apple.NRD.UpdateBrainService`) or a library of it. Spyware that hid
/// in this folder ran under its own names directly in it (`bh`, `rolexd`);
/// those are still reported, and a running process here without Apple's
/// system signature is a detection of its own (ios_integrity.rs).
const ROLE_STAGING: [&str; 2] = [
    "/private/var/db/com.apple.xpc.roleaccountd.staging/exec/",
    "/var/db/com.apple.xpc.roleaccountd.staging/exec/",
];
pub(crate) fn staged_apple_service(path: &str) -> bool {
    let Some(rest) = ROLE_STAGING.iter().find_map(|p| path.strip_prefix(p)) else {
        return false;
    };
    let Some((bundle, file)) = rest.split_once('/') else {
        return false;
    };
    let numbered = bundle.strip_suffix(".xpc").is_some_and(|n| {
        n.split_once('.').is_some_and(|(a, b)| {
            !a.is_empty()
                && !b.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && b.bytes().all(|c| c.is_ascii_digit())
        })
    });
    numbered
        && !file.is_empty()
        && !file.contains('/')
        && (file.starts_with("com.apple.") || file.ends_with(".dylib"))
}
pub fn location(path: &str) -> Location {
    if path.contains("/../") || path.contains("/./") {
        return Location::Suspicious("a disguised path");
    }
    if staged_apple_service(path) {
        return Location::Expected;
    }
    if JAILBREAK.iter().any(|p| path.starts_with(p))
        || (path.starts_with("/private/preboot/") && path.contains("/jb-"))
    {
        return Location::Jailbreak;
    }
    if let Some((_, what)) = SUSPICIOUS.iter().find(|(p, _)| path.starts_with(p)) {
        return Location::Suspicious(what);
    }
    if EXPECTED.iter().any(|p| path.starts_with(p)) {
        Location::Expected
    } else {
        Location::Unrecognised
    }
}
/// Apple's sealed system volume (iOS 15 and later) and its signed images:
/// nothing outside Apple can place a program there. A program there sharing
/// a name with a spyware process is Apple's own (such as `BackupAgent`).
pub(crate) fn sealed(path: &str) -> bool {
    [
        "/System/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/Developer/",
        "/private/preboot/Cryptexes/",
    ]
    .iter()
    .any(|p| path.starts_with(p))
        || (path.starts_with("/Applications/") && location(path) == Location::Expected)
}
/// The executable of a `ps` command line, without its arguments. Bundled
/// programs are named after their bundle, which may contain spaces:
/// `.../Some App.app/Some App -arg`.
pub fn executable_of(command: &str) -> &str {
    for marker in [".app/", ".appex/", ".xpc/"] {
        let Some(at) = command.find(marker) else {
            continue;
        };
        let bundle = command[..at].rsplit('/').next().unwrap_or("");
        let rest = &command[at + marker.len()..];
        if !bundle.is_empty()
            && rest.starts_with(bundle)
            && rest[bundle.len()..]
                .chars()
                .next()
                .is_none_or(char::is_whitespace)
        {
            return &command[..at + marker.len() + bundle.len()];
        }
    }
    command.split_whitespace().next().unwrap_or(command)
}
/// Services that parse incoming iMessages and their attachments.
pub(crate) fn message_parser(name: &str) -> bool {
    name.contains("BlastDoor")
        || [
            "IMTranscoderAgent",
            "imagent",
            "IMDPersistenceAgent",
            "MessagesBlastDoorService",
        ]
        .contains(&name)
}
/// Apple services that handle what others send: messages, web pages,
/// media and the radios. Exploits from afar arrive through them.
fn remote_surface(name: &str) -> bool {
    message_parser(name)
        || name.contains("WebContent")
        || [
            "mediaserverd",
            "audiomxd",
            "mediaplaybackd",
            "videocodecd",
            "avconferenced",
            "mediaanalysisd",
            "photoanalysisd",
            "identityservicesd",
            "apsd",
            "wifid",
            "bluetoothd",
            "BTLEServer",
            "CommCenter",
            "nearbyd",
            "sharingd",
            "rapportd",
            "mDNSResponder",
        ]
        .contains(&name)
}
fn imitates_apple(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("com.apple")
        || (lower.len() >= 4
            && lower.ends_with('d')
            && lower.bytes().all(|c| c.is_ascii_lowercase()))
}
fn rfc3339(unix: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

#[derive(Deserialize, Default)]
struct StepStatus {
    #[serde(default)]
    status: String,
    #[serde(default)]
    files: Option<u64>,
    #[serde(default)]
    skipped: Option<u64>,
    #[serde(default)]
    archive: Option<String>,
    #[serde(default)]
    modified: Option<i64>,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Status {
    #[serde(default)]
    crash_reports: StepStatus,
    #[serde(default)]
    sysdiagnose: StepStatus,
    #[serde(default)]
    unified_log: StepStatus,
}
pub(crate) fn read_bounded(path: &Path, limit: u64) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    std::fs::read(path)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// One executable found in an unusual place, with where it was seen.
#[derive(Default)]
struct Sighting {
    reboots: Vec<Option<i64>>,
    crashes: Vec<Option<String>>,
    /// Named in iOS's reports on use of the processor, memory or disk.
    reported: Vec<Option<String>>,
    /// Listed among the processes running when the sysdiagnose was created.
    running: bool,
    /// Entries it wrote to the system log, and the first and last of them.
    logged: Option<(u64, String, String)>,
}
/// The commands of the processes in a sysdiagnose's `ps.txt` (the `ps`
/// output with a `COMMAND` column, which holds the executable's full path).
pub fn parse_process_list(text: &str) -> Vec<String> {
    let mut lines = text.lines();
    if !lines.by_ref().any(|line| line.contains("COMMAND")) {
        return Vec::new();
    }
    // The columns before the command (user, ids, times) never hold a '/',
    // so the command starts at the first one, wherever the columns align.
    lines
        .filter_map(|line| {
            let start = line.find(" /")? + 1;
            Some(line[start..].trim_end())
        })
        .take(10_000)
        .map(|command| bounded(command, 1024))
        .collect()
}

/// Process traces gathered from the sysdiagnose and the crash reports.
struct Traces<'a> {
    matches: Matches<'a>,
    places: BTreeMap<String, Sighting>,
    /// The programs this iPhone ran from its system volume: iOS's own, which
    /// the analysis of the backup must not take for imitations.
    programs: BTreeSet<String>,
}
impl Traces<'_> {
    fn seen(&mut self, path: &str) {
        if sealed(path) && self.programs.len() < 20_000 {
            if let Some(name) = path.rsplit('/').next().filter(|n| !n.is_empty()) {
                self.programs.insert(bounded(name, 200));
            }
        }
    }
    /// Signed indicators for a program: its path always, its process and
    /// file names only outside Apple's sealed volume, where another program
    /// may share a spyware's name.
    fn inspect(&mut self, report: &mut Report, path: &str, artifact: &str, when: Option<String>) {
        let from = report.findings.len();
        self.matches
            .inspect(report, Kind::FilePath, path, artifact, when.clone());
        if !sealed(path) {
            let name = path.rsplit('/').next().unwrap_or("");
            self.matches
                .inspect(report, Kind::ProcessName, name, artifact, when.clone());
            self.matches
                .inspect(report, Kind::FileName, name, artifact, when.clone());
        }
        crate::model::about(report, from, &format!("process {path}"));
    }
    /// shutdown.log: the processes that delayed each reboot. Returns the
    /// detail of its check.
    fn shutdown(&mut self, text: &str, report: &mut Report) -> String {
        let (entries, reboots) = parse_shutdown_log(text);
        let times: Vec<i64> = entries.iter().filter_map(|e| e.at).collect();
        for entry in &entries {
            let when = entry.at.and_then(rfc3339);
            let artifact = format!(
                "shutdown.log, process delaying a reboot{}",
                when.as_deref()
                    .map(|w| format!(" on {w}"))
                    .unwrap_or_default()
            );
            self.seen(&entry.path);
            self.inspect(report, &entry.path, &artifact, when);
            if location(&entry.path) != Location::Expected {
                self.places
                    .entry(entry.path.clone())
                    .or_default()
                    .reboots
                    .push(entry.at);
            }
        }
        let span = match (times.iter().min(), times.iter().max()) {
            (Some(a), Some(b)) => format!(
                " from {} to {}",
                rfc3339(*a).unwrap_or_default(),
                rfc3339(*b).unwrap_or_default()
            ),
            _ => String::new(),
        };
        format!(
            "{reboots} reboot record(s){span}; {} process(es) delayed a reboot. Each was checked against signed process and path indicators and for executables running from unusual folders (the method Kaspersky used to find Pegasus).",
            entries.len()
        )
    }
    /// Processes running when the sysdiagnose was created: an active
    /// infection shows here even if it never crashed or delayed a reboot.
    fn running(
        &mut self,
        commands: &[String],
        evidence: &crate::ios_integrity::Evidence,
        created: &Option<String>,
        report: &mut Report,
    ) {
        let artifact = format!(
            "process running when the sysdiagnose was created{}",
            created
                .as_deref()
                .map(|w| format!(" on {w}"))
                .unwrap_or_default()
        );
        // A program chooses what `ps` shows; the spindump has its real path.
        let programs: BTreeSet<&str> = commands
            .iter()
            .map(|command| executable_of(command))
            .chain(evidence.program_paths())
            .collect();
        for name in evidence.names_without_path() {
            self.matches
                .inspect(report, Kind::ProcessName, name, &artifact, created.clone());
        }
        for executable in programs {
            self.seen(executable);
            self.matches.inspect(
                report,
                Kind::FilePath,
                executable,
                &artifact,
                created.clone(),
            );
            if !sealed(executable) {
                let name = executable.rsplit('/').next().unwrap_or("");
                self.matches
                    .inspect(report, Kind::ProcessName, name, &artifact, created.clone());
            }
            // Only folders where code never runs, and jailbreaks: an
            // unrecognised but plausible system folder in a full process list
            // would be noise.
            if matches!(
                location(executable),
                Location::Suspicious(_) | Location::Jailbreak
            ) {
                self.places
                    .entry(executable.to_string())
                    .or_default()
                    .running = true;
            }
        }
    }
    /// The system log: every executable that wrote to it over the days it
    /// keeps, which shutdown.log alone does not cover on iOS 26. Returns the
    /// libraries from outside the system that wrote to it.
    fn unified(
        &mut self,
        archive: &Path,
        status: &Status,
        cancel: &std::sync::atomic::AtomicBool,
        report: &mut Report,
    ) -> Vec<crate::unified::Library> {
        let mut summary = crate::unified::processes(archive, cancel);
        for process in &summary.processes {
            let path = executable_of(&process.path);
            self.seen(path);
            let artifact = format!(
                "system log, program that ran between {} and {}",
                process.first, process.last
            );
            self.inspect(report, path, &artifact, Some(process.last.clone()));
            // As with the process list: only folders where code never runs
            // and jailbreaks; days of ordinary programs would otherwise be noise.
            if matches!(
                location(path),
                Location::Suspicious(_) | Location::Jailbreak
            ) {
                self.places.entry(path.to_string()).or_default().logged =
                    Some((process.entries, process.first.clone(), process.last.clone()));
            }
        }
        let complete = summary.complete && status.unified_log.status == "completed";
        report.check(
            "ios_unified_log",
            if summary.files > 0 && complete { "completed" } else { "failed" },
            &format!(
                "{} programs that wrote {} entries to the system log ({} files{}) checked against signed process and path indicators and for executables running from unusual folders. Only which programs ran and when was read, never the messages.",
                summary.processes.len(),
                summary.entries,
                summary.files,
                if complete { "" } else { "; read in part, within the analysis limits" }
            ),
        );
        if !complete {
            report.limitations.push("The system log of the sysdiagnose was read in part: it was larger than the analysis limits or partly unreadable. Programs that ran only in the unread part were not checked.".into());
        }
        std::mem::take(&mut summary.libraries)
    }
    /// Crash reports: signed indicators and unusual locations. Returns the
    /// crashes of the iMessage parsers and the pointer authentication
    /// failures of services that handle what others send.
    fn crashes<'c>(
        &mut self,
        crashes: &'c [(String, Crash)],
        report: &mut Report,
    ) -> (Vec<(String, String)>, Vec<&'c Crash>) {
        let mut parsers = Vec::new();
        let mut forged = Vec::new();
        for (file, crash) in crashes {
            if crash.pointer_authentication
                && remote_surface(&crash.name)
                && crash.path.as_deref().is_none_or(sealed)
            {
                forged.push(crash);
            }
            let artifact = format!("crash report {file}");
            if !crash.path.as_deref().is_some_and(sealed) {
                self.matches.inspect(
                    report,
                    Kind::ProcessName,
                    &crash.name,
                    &artifact,
                    crash.at.clone(),
                );
            }
            if let Some(path) = &crash.path {
                self.matches
                    .inspect(report, Kind::FilePath, path, &artifact, crash.at.clone());
                if location(path) != Location::Expected {
                    self.places
                        .entry(path.clone())
                        .or_default()
                        .crashes
                        .push(crash.at.clone());
                }
            }
            if let Some(at) = crash.at.as_ref().filter(|_| message_parser(&crash.name)) {
                parsers.push((at.clone(), crash.name.clone()));
            }
        }
        (parsers, forged)
    }
}

impl Traces<'_> {
    /// iOS's reports on programs that used too much of the phone: where
    /// each ran from, as with crashes.
    fn reported(&mut self, programs: &[(String, Crash)], report: &mut Report) {
        for (file, program) in programs {
            let Some(path) = program.path.as_deref().map(executable_of) else {
                continue;
            };
            let artifact = format!("diagnostic report {file}");
            self.seen(path);
            self.inspect(report, path, &artifact, program.at.clone());
            if matches!(
                location(path),
                Location::Suspicious(_) | Location::Jailbreak
            ) {
                self.places
                    .entry(path.to_string())
                    .or_default()
                    .reported
                    .push(program.at.clone());
            }
        }
    }
}

const REINFECTION: &str = "Do not reset or update the phone yet: preserve the report and contact a qualified incident responder or a support organisation for people targeted by surveillance. A reboot interrupts most mercenary spyware but does not remove the means of reinfection.";

/// Whether the diagnostics are a folder of the session. A link in its place
/// is not one: what it points at is not the phone's.
pub(crate) fn is_folder(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir())
}

/// `over_usb` when the phone was read in this scan: the iPhone transport then
/// always makes the folder. A copy the person chose has none, and nothing of
/// it is missing.
pub fn analyze(
    dir: &Path,
    over_usb: bool,
    rules: &VerifiedRules,
    report: &mut Report,
    cancel: &std::sync::atomic::AtomicBool,
) {
    if !is_folder(dir) {
        let absent = std::fs::symlink_metadata(dir)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        if over_usb || !absent {
            // Nothing is read from it, and the report says so.
            let unread = Status::default();
            sysdiagnose_check(&unread, false, "", report);
            crash_check(&unread, &[], 0, 0, 0, report);
            unread_checks(&unread, report);
        }
        return;
    }
    // Without its account of what it read, everything it was to read failed.
    let status = read_bounded(&dir.join("status.json"), 64 * 1024)
        .and_then(|t| serde_json::from_str::<Status>(&t).ok())
        .unwrap_or_default();
    let mut traces = Traces {
        matches: Matches::new(rules),
        places: BTreeMap::new(),
        programs: BTreeSet::new(),
    };
    let shutdown = read_bounded(&dir.join("shutdown.log"), MAX_SHUTDOWN_BYTES);
    let shutdown_detail = shutdown
        .as_deref()
        .map(|text| traces.shutdown(text, report))
        .unwrap_or_default();
    let running = read_bounded(&dir.join("ps.txt"), 8 * 1024 * 1024)
        .map(|text| parse_process_list(&text))
        .unwrap_or_default();
    let created = status.sysdiagnose.modified.and_then(rfc3339);
    let evidence = crate::ios_integrity::Evidence::read(dir);
    traces.running(&running, &evidence, &created, report);
    let archive = dir.join("logarchive");
    let libraries = if ["completed", "truncated"].contains(&status.unified_log.status.as_str()) {
        traces.unified(&archive, &status, cancel, report)
    } else {
        Vec::new()
    };
    // The system log is personal data: deleted as soon as it has been read.
    let _ = std::fs::remove_dir_all(&archive);
    if !running.is_empty() {
        report.check(
            "ios_running_processes",
            "completed",
            &format!(
                "{} process(es) were running when the sysdiagnose was created{}. Each was checked against signed process and path indicators and for executables running from unusual folders.",
                running.len(),
                created.as_deref().map(|w| format!(" on {w}")).unwrap_or_default()
            ),
        );
    }
    sysdiagnose_check(&status, shutdown.is_some(), &shutdown_detail, report);
    let (crashes, reported, unreadable) = read_crashes(dir);
    let (parser_crashes, forged) = traces.crashes(&crashes, report);
    traces.reported(&reported, report);
    let (detections, jailbroken) = place_findings(&traces.places, &created, report);
    // How each running process was signed and started, the code it ran and
    // the system volume: rules of iOS that spyware has to break.
    let integrity = crate::ios_integrity::analyze(
        &evidence,
        report,
        &libraries,
        created.clone(),
        !jailbroken.is_empty(),
    );
    traces.programs.extend(integrity.programs.iter().cloned());
    if !traces.programs.is_empty() {
        let list: Vec<&str> = traces.programs.iter().map(String::as_str).collect();
        // Best effort: the backup analysis only gains context from it.
        let _ = write_seen_programs(dir, &(list.join("\n") + "\n"));
    }
    jailbreak_finding(&jailbroken, &integrity, &created, report);
    forged_pointer_findings(&forged, report);
    cluster_findings(&parser_clusters(parser_crashes), report);
    crash_check(
        &status,
        &crashes,
        reported.len(),
        unreadable,
        detections,
        report,
    );
    unread_checks(&status, report);
    if traces.matches.truncated {
        report.check(
            "ios_diagnostics_finding_limit",
            "skipped",
            "Finding limit reached; process traces are incomplete.",
        );
    }
}

/// The checks that read the sysdiagnose or the system log and gave no result,
/// with the reason: a report that does not name a check reads as if it had
/// been done. They are skipped only when the phone was read and has no
/// sysdiagnose, nor was seen making one. Any other way of having no result
/// is a failure.
fn unread_checks(status: &Status, report: &mut Report) {
    let (outcome, why) = match status.sysdiagnose.status.as_str() {
        "absent" => ("skipped", "This check reads the sysdiagnose, which the deep check creates; this scan did not include it."),
        "completed" | "no_shutdown_log" => ("failed", "The sysdiagnose did not hold what this check reads."),
        _ => ("failed", "The sysdiagnose this check reads could not be read."),
    };
    for id in [
        "ios_running_processes",
        "ios_code_integrity",
        "ios_system_volume",
        "ios_unified_log",
    ] {
        if !report.checks.iter().any(|c| c.id == id) {
            report.check(id, outcome, why);
        }
    }
}
/// The check of the shutdown log, from what the adapter found of the
/// sysdiagnose.
fn sysdiagnose_check(status: &Status, has_shutdown: bool, detail: &str, report: &mut Report) {
    let sysdiagnose = &status.sysdiagnose;
    let archive = match (&sysdiagnose.archive, sysdiagnose.modified.and_then(rfc3339)) {
        (Some(a), Some(m)) => format!(" Source: {} (created {m}).", bounded(a, 120)),
        (Some(a), None) => format!(" Source: {}.", bounded(a, 120)),
        _ => String::new(),
    };
    let how = "To include it, press and release both volume buttons and the side button together (about one second, until a short vibration; do not hold them, which starts Emergency SOS), wait about 10 minutes and scan again.";
    match (sysdiagnose.status.as_str(), has_shutdown) {
        ("completed", true) => report.check("ios_shutdown_log", "completed", &format!("{detail}{archive}")),
        ("absent", _) => report.check("ios_shutdown_log", "skipped", &format!("The phone has no sysdiagnose, which holds the shutdown log of past reboots. {how}")),
        ("timeout", _) => report.check("ios_shutdown_log", "failed", &format!("A sysdiagnose was still being generated when the scan ended. Scan again in a few minutes to include it.{archive}")),
        ("too_large", _) => report.check("ios_shutdown_log", "failed", &format!("The newest sysdiagnose is too large for the free disk space; its shutdown log was not read.{archive}")),
        ("missing", _) => report.check("ios_shutdown_log", "failed", &format!("The sysdiagnose asked for in this scan was not found on the phone. Scan again with the deep check to include it.{archive}")),
        ("no_shutdown_log", _) => report.check("ios_shutdown_log", "failed", &format!("The newest sysdiagnose has no shutdown log.{archive} {how}")),
        _ => report.check("ios_shutdown_log", "failed", "The sysdiagnose could not be read over USB. The shutdown log was not analysed."),
    }
}
/// The reports of one kind, each with its file name.
type Reports = Vec<(String, Crash)>;
/// The crash reports copied over USB, also when the copy was cut short, with
/// their file names; the reports of programs that used too much of the
/// phone; and how many could not be read.
fn read_crashes(dir: &Path) -> (Reports, Reports, u64) {
    let mut crashes = Vec::new();
    let mut reported = Vec::new();
    let mut unreadable = 0;
    let files = walkdir::WalkDir::new(dir.join("crash"))
        .follow_links(false)
        .max_depth(6)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .take(MAX_REPORTS);
    for file in files {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let Some(text) = read_bounded(&file, MAX_REPORT_BYTES) else {
            unreadable += 1;
            continue;
        };
        let name = bounded(&name, 200);
        if let Some(crash) = parse_crash_report(&text) {
            crashes.push((name, crash));
        } else if let Some(program) = parse_resource_report(&text) {
            reported.push((name, program));
        }
    }
    (crashes, reported, unreadable)
}
/// What was seen of an executable in an unusual place, as facts, and when
/// it was last seen.
fn place_facts(
    name: &str,
    seen: &Sighting,
    programs: &crate::ios_backup::Programs,
    created: &Option<String>,
) -> (Vec<String>, Option<String>) {
    let mut facts = Vec::new();
    if !seen.reboots.is_empty() {
        let mut dates: Vec<String> = seen
            .reboots
            .iter()
            .flatten()
            .filter_map(|t| rfc3339(*t))
            .collect();
        dates.sort();
        dates.dedup();
        let listed = if dates.is_empty() {
            String::new()
        } else {
            format!(
                " ({})",
                dates.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
            )
        };
        facts.push(format!(
            "delayed {} reboot(s) in shutdown.log{listed}",
            seen.reboots.len()
        ));
    }
    if !seen.crashes.is_empty() {
        facts.push(format!("crashed {} time(s)", seen.crashes.len()));
    }
    if !seen.reported.is_empty() {
        facts.push(format!(
            "named in {} report(s) of iOS on heavy use of the phone",
            seen.reported.len()
        ));
    }
    if seen.running {
        facts.push("was running when the sysdiagnose was created".into());
    }
    if let Some((entries, first, last)) = &seen.logged {
        facts.push(format!(
            "wrote {entries} entries to the system log from {first} to {last}"
        ));
    }
    if let Some(real) = programs.imitated(name) {
        facts.push(format!("its name imitates the iOS program {real}"));
    } else if imitates_apple(name) {
        facts.push("its name imitates an Apple system service".into());
    }
    let last = seen
        .reboots
        .iter()
        .flatten()
        .filter_map(|t| rfc3339(*t))
        .chain(seen.crashes.iter().flatten().cloned())
        .chain(seen.reported.iter().flatten().cloned())
        .chain(seen.running.then(|| created.clone()).flatten())
        .chain(seen.logged.as_ref().map(|(_, _, last)| last.clone()))
        .max();
    (facts, last)
}
/// Executables outside the system and installed apps. Returns how many ran
/// from folders where code never runs, and those of a jailbreak, with when.
fn place_findings(
    places: &BTreeMap<String, Sighting>,
    created: &Option<String>,
    report: &mut Report,
) -> (usize, Vec<(String, Option<String>)>) {
    let programs = crate::ios_backup::Programs::load(None);
    let mut detections = 0;
    let mut jailbroken = Vec::new();
    for (path, seen) in places {
        if report.findings.len() >= 500 {
            break;
        }
        let name = path.rsplit('/').next().unwrap_or("");
        let (facts, last) = place_facts(name, seen, &programs, created);
        let mut item = match location(path) {
            // One finding for the phone, below.
            Location::Jailbreak => {
                jailbroken.push((path.clone(), last));
                continue;
            }
            Location::Suspicious(what) => {
                detections += 1;
                finding(
                    "enigm.behavior.ios_process_unusual_location",
                    "ios_unusual_process",
                    "high",
                    "medium",
                    &format!("{path}: an executable ran from {what}, where iOS and App Store apps never run code; {}", facts.join("; ")),
                    last,
                    "Behavioural detection: no published indicator names this process. Pegasus ran from such folders; jailbreak tools can too. A jailbroken phone also loses the protections that keep spyware out.",
                    REINFECTION,
                )
            }
            _ => finding(
                "enigm.heuristic.ios_unrecognised_process_location",
                "ios_unrecognised_process",
                "medium",
                "low",
                &format!("{path}: an executable ran from a folder this analysis does not recognise; {}", facts.join("; ")),
                last,
                "Review point: new iOS versions may use folders this analysis does not know yet. It is not, on its own, a sign of infection.",
                "Ask an expert to review the process if you cannot identify it.",
            ),
        };
        item.subject = Some(bounded(&format!("process {path}"), 300));
        report.findings.push(item);
    }
    (detections, jailbroken)
}
/// A jailbreak turns off the protections that keep spyware out, and
/// stalkerware for iPhone that reads messages needs one: one finding.
fn jailbreak_finding(
    jailbroken: &[(String, Option<String>)],
    integrity: &crate::ios_integrity::Outcome,
    created: &Option<String>,
    report: &mut Report,
) {
    let mut paths: Vec<&str> = jailbroken.iter().map(|(p, _)| p.as_str()).collect();
    for path in &integrity.jailbreak_paths {
        if !paths.contains(&path.as_str()) {
            paths.push(path);
        }
    }
    let mut facts = Vec::new();
    if !paths.is_empty() {
        facts.push(format!(
            "the iPhone is jailbroken: programs ran from a jailbreak's folders ({})",
            paths.iter().take(5).copied().collect::<Vec<_>>().join(", ")
        ));
    }
    facts.extend(integrity.jailbreak.iter().cloned());
    if facts.is_empty() || report.findings.len() >= 500 {
        return;
    }
    let when = jailbroken
        .iter()
        .filter_map(|(_, at)| at.clone())
        .max()
        .or_else(|| {
            (!integrity.jailbreak.is_empty())
                .then(|| created.clone())
                .flatten()
        });
    report.findings.push(finding(
        "enigm.heuristic.ios_jailbreak",
        "ios_system_integrity",
        "high",
        "medium",
        &format!("System integrity: {}", facts.join("; ")),
        when,
        "Review point: jailbreaking an iPhone is sometimes done by its owner. It also removes the protections that keep spyware out and lets it hide from scans like this one.",
        "If you did not modify this phone yourself, ask an expert to review it before using it for sensitive conversations: a modified system loses protections that stop spyware.",
    ));
}
/// A pointer authentication failure in a service that handles what others
/// send: one crash is enough to look at, unlike other crashes.
fn forged_pointer_findings(forged: &[&Crash], report: &mut Report) {
    for crash in forged.iter().take(10) {
        if report.findings.len() >= 500 {
            break;
        }
        let shown = crash.path.clone().unwrap_or_else(|| crash.name.clone());
        let mut item = finding(
            "enigm.heuristic.ios_pointer_authentication_crash",
            "ios_exploit_crash",
            "medium",
            "low",
            &format!(
                "{shown}: crashed with a pointer authentication failure{}",
                crash.at.as_deref().map(|at| format!(" on {at}")).unwrap_or_default()
            ),
            crash.at.clone(),
            "Review point: this protection stops a process that follows a forged code pointer, which is how exploits take control; a failed attempt makes it crash. A bug in Apple's software can cause it too.",
            "If you are at risk of targeted surveillance, update iOS, turn on Lockdown Mode and ask an expert to review the phone.",
        );
        item.subject = Some(bounded(&format!("process {shown}"), 300));
        report.findings.push(item);
    }
}
/// Crashes of the iMessage parsers grouped by the hour that starts each group.
fn parser_clusters(mut crashes: Vec<(String, String)>) -> Vec<Vec<(String, String)>> {
    let unix = |at: &str| {
        OffsetDateTime::parse(at, &Rfc3339)
            .ok()
            .map(|t| t.unix_timestamp())
    };
    crashes.sort();
    let mut clusters: Vec<Vec<(String, String)>> = Vec::new();
    for crash in crashes {
        let within = clusters.last().is_some_and(|cluster| {
            unix(&crash.0)
                .zip(unix(&cluster[0].0))
                .is_some_and(|(t, start)| t - start <= 3600)
        });
        match clusters.last_mut() {
            Some(cluster) if within => cluster.push(crash),
            _ => clusters.push(vec![crash]),
        }
    }
    clusters
}
/// Repeated crashes of the iMessage parsers within one hour.
fn cluster_findings(clusters: &[Vec<(String, String)>], report: &mut Report) {
    for cluster in clusters.iter().filter(|c| c.len() >= 2).take(10) {
        if report.findings.len() >= 500 {
            break;
        }
        let mut names: Vec<&str> = cluster.iter().map(|(_, n)| n.as_str()).collect();
        names.sort();
        names.dedup();
        report.findings.push(finding(
            "enigm.heuristic.ios_message_parser_crashes",
            "ios_message_parser_crashes",
            "medium",
            "low",
            &format!(
                "{} crashes of the services that process incoming iMessages ({}) between {} and {}",
                cluster.len(),
                names.join(", "),
                cluster[0].0,
                cluster[cluster.len() - 1].0
            ),
            Some(cluster[cluster.len() - 1].0.clone()),
            "Review point: zero-click exploits such as FORCEDENTRY and BLASTPASS were delivered through these services, and failed attempts crash them. Malformed but harmless messages can crash them too.",
            "Note who wrote to you around those times. If you are at risk of targeted surveillance, enable Lockdown Mode and ask an expert to review the phone.",
        ));
    }
}
fn crash_check(
    status: &Status,
    crashes: &[(String, Crash)],
    reported: usize,
    unreadable: u64,
    detections: usize,
    report: &mut Report,
) {
    if status.crash_reports.status != "completed" {
        let copied = crashes.len() + reported;
        report.check(
            "ios_crash_reports",
            "failed",
            &if copied == 0 {
                "Crash reports could not be read over USB.".to_string()
            } else {
                format!("The copy of the crash reports was cut short: the {copied} already copied were checked, the rest could not be read over USB.")
            },
        );
        return;
    }
    let dates: Vec<&String> = crashes.iter().filter_map(|(_, c)| c.at.as_ref()).collect();
    let span = match (dates.iter().min(), dates.iter().max()) {
        (Some(a), Some(b)) => format!(" from {a} to {b}"),
        _ => String::new(),
    };
    let files = status.crash_reports.files.unwrap_or(0);
    // Reports the phone deleted meanwhile, too large or damaged. A few are
    // ordinary, and said; more than that is not the check it should be.
    let skipped = status.crash_reports.skipped.unwrap_or(0);
    let lost = unreadable.saturating_add(skipped);
    let outcome = if lost.saturating_mul(10) > files.saturating_add(skipped) {
        "failed"
    } else {
        "completed"
    };
    let gap = if lost == 0 {
        String::new()
    } else {
        format!(" {lost} more could not be copied or read.")
    };
    report.check("ios_crash_reports", outcome, &format!(
        "{} crash report(s){span} read over USB ({} other diagnostic reports). Crashed process names and paths were checked against signed indicators and for unusual locations; {detections} executable(s) ran from folders where code never runs. The phone keeps crash reports for a limited time.{gap}",
        crashes.len(),
        files.saturating_sub(crashes.len() as u64 + unreadable)
    ));
}
// Every field of a finding, in the order the report shows them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finding(
    rule: &str,
    category: &str,
    severity: &str,
    confidence: &str,
    evidence: &str,
    timestamp: Option<String>,
    limitation: &str,
    recommendation: &str,
) -> Finding {
    let digest = Sha256::digest(format!("{rule}\0{evidence}").as_bytes());
    Finding {
        id: format!("ios.{}", crate::hex(&digest))[..44].into(),
        category: category.into(),
        source: "https://github.com/enigm-llc/enigm-scan".into(),
        evidence: bounded(evidence, 1800),
        severity: severity.into(),
        confidence: confidence.into(),
        timestamp,
        rule: rule.into(),
        rule_version: "1".into(),
        subject: None,
        techniques: Vec::new(),
        limitations: vec![limitation.into()],
        recommendation: recommendation.into(),
    }
}

/// Leaves the programs seen here for the backup analysis, in the diagnostics
/// folder. The iPhone helper wrote that folder, so nothing in it is trusted.
/// The folder is opened from the session folder the app created, in one step
/// that never follows a link (a diagnostics folder that is a link is
/// refused), and the file is created new inside it (`fresh_file`).
fn write_seen_programs(dir: &Path, text: &str) -> std::io::Result<()> {
    use cap_fs_ext::DirExt;
    let (Some(session), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err(std::io::Error::other("no session folder"));
    };
    let session = cap_std::fs::Dir::open_ambient_dir(session, cap_std::ambient_authority())?;
    let folder = session.open_dir_nofollow(name)?;
    crate::fresh_file::write_in(&folder, crate::ios_backup::SEEN_PROGRAMS, text.as_bytes())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_program_is_judged_by_where_the_kernel_says_it_is() {
        let (rules, dir) = case(
            r#"{"sysdiagnose":{"status":"completed","modified":1797000000},"crashReports":{"status":"completed","files":0}}"#,
        );
        let staging = "/private/var/db/com.apple.xpc.roleaccountd.staging/bh";
        // It tells `ps` it is one of iOS's own.
        std::fs::write(
            dir.path().join("ps.txt"),
            "USER PID COMMAND\nroot 990 /usr/libexec/keybagd -t 15\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("spindump-nosymbols.txt"),
            format!("OS Version:       iPhone OS 27.0 (Build 24A437)\n\nProcess:          bh [990]\nPath:             {staging}\n"),
        )
        .unwrap();
        let report = analyzed(&rules, dir.path());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == "enigm.behavior.ios_process_unusual_location"
                    && f.evidence.starts_with(staging)),
            "{:?}",
            report.findings
        );
        assert!(report.findings.iter().any(|f| f.id.starts_with("ioc.")));
    }
    #[test]
    fn crash_reports_already_copied_count_when_the_copy_is_cut_short() {
        let (rules, dir) = case(r#"{"crashReports":{"status":"failed"}}"#);
        std::fs::create_dir(dir.path().join("crash")).unwrap();
        std::fs::write(
            dir.path().join("crash/bh.ips"),
            "{\"bug_type\":\"309\",\"name\":\"bh\",\"timestamp\":\"2026-11-20 10:10:10.00 +0000\"}\n{\"procName\":\"bh\",\"procPath\":\"/private/var/tmp/bh\"}",
        )
        .unwrap();
        let report = analyzed(&rules, dir.path());
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule == "enigm.behavior.ios_process_unusual_location"));
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "ios_crash_reports")
            .unwrap();
        assert_eq!(check.status, "failed");
        assert!(check.detail.contains("the 1 already copied"));
    }
    #[test]
    fn crash_reports_that_were_lost_are_told() {
        let check = |files: u64, skipped: u64| {
            let (rules, dir) = case(&format!(
                r#"{{"crashReports":{{"status":"completed","files":{files},"skipped":{skipped}}}}}"#
            ));
            let check = analyzed(&rules, dir.path())
                .checks
                .into_iter()
                .find(|c| c.id == "ios_crash_reports")
                .unwrap();
            (check.status, check.detail)
        };
        let (status, detail) = check(200, 0);
        assert_eq!(status, "completed");
        assert!(detail.ends_with("for a limited time."));
        // One the phone deleted while the others were read.
        let (status, detail) = check(200, 1);
        assert_eq!(status, "completed");
        assert!(detail.ends_with(" 1 more could not be copied or read."));
        assert_eq!(check(200, 100).0, "failed");
        assert_eq!(check(0, 3).0, "failed");
    }
    #[test]
    fn reports_on_heavy_use_say_where_a_program_ran() {
        let text = |path: &str| {
            format!("{{\"bug_type\":\"202\",\"timestamp\":\"2026-11-20 10:10:10.00 +0000\",\"os_version\":\"iPhone OS 27.0 (24A437)\"}}\nDate/Time:        2026-11-20 10:05:10.000 +0000\nOS Version:       iPhone OS 27.0 (Build 24A437)\n\nCommand:          helper\nPath:             {path}\n")
        };
        let (rules, dir) = case(r#"{"crashReports":{"status":"completed","files":2}}"#);
        std::fs::create_dir(dir.path().join("crash")).unwrap();
        for (file, path) in [
            ("a.cpu_resource.ips", "/private/var/tmp/helper"),
            ("b.cpu_resource.ips", "/System/Library/CoreServices/backupd"),
        ] {
            std::fs::write(dir.path().join("crash").join(file), text(path)).unwrap();
        }
        let report = analyzed(&rules, dir.path());
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(report.findings[0]
            .evidence
            .contains("named in 1 report(s) of iOS on heavy use"));
        assert_eq!(
            report.findings[0].timestamp.as_deref(),
            Some("2026-11-20T10:10:10.00+00:00")
        );
    }
    /// The app's indicators and a diagnostics folder with this status.
    fn case(status: &str) -> (VerifiedRules, tempfile::TempDir) {
        let release: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../intelligence/release.json")).unwrap();
        let rules = VerifiedRules::verify(
            include_bytes!("../../../src-tauri/resources/intelligence/bundle-v3.json"),
            include_bytes!("../../../src-tauri/resources/intelligence/public-key.bin"),
            release["issuedAt"].as_i64().unwrap(),
            1,
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("status.json"), status).unwrap();
        (rules, dir)
    }
    fn analyzed(rules: &VerifiedRules, dir: &Path) -> Report {
        let mut report = Report::new("ios", 1);
        analyze(
            dir,
            true,
            rules,
            &mut report,
            &std::sync::atomic::AtomicBool::new(false),
        );
        report
    }
    #[cfg(unix)]
    #[test]
    fn seen_programs_never_follow_a_link_left_in_the_folder() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("ios-diagnostics");
        std::fs::create_dir(&dir).unwrap();
        let outside = root.path().join("outside.txt");
        std::fs::write(&outside, "kept\n").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join(crate::ios_backup::SEEN_PROGRAMS)).unwrap();
        write_seen_programs(&dir, "/usr/bin/id\n").unwrap();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "kept\n");
        let written = dir.join(crate::ios_backup::SEEN_PROGRAMS);
        assert!(std::fs::symlink_metadata(&written).unwrap().is_file());
        assert_eq!(std::fs::read_to_string(&written).unwrap(), "/usr/bin/id\n");
        // A diagnostics folder that is itself a link is refused, wherever the
        // link points: outside the session or to another folder inside it.
        let outside_dir = tempfile::tempdir().unwrap();
        let inside_dir = root.path().join("inside");
        std::fs::create_dir(&inside_dir).unwrap();
        for target in [outside_dir.path(), inside_dir.as_path()] {
            let linked = root.path().join("linked-diagnostics");
            let _ = std::fs::remove_file(&linked);
            std::os::unix::fs::symlink(target, &linked).unwrap();
            assert!(write_seen_programs(&linked, "x\n").is_err());
            assert!(std::fs::read_dir(target).unwrap().next().is_none());
        }
    }

    use super::*;
    // Shape of the shutdown log in sysdiagnose archives (iOS 15-18).
    const SHUTDOWN: &str = "\
remaining client pid: 1023 (/usr/libexec/backboardd)
remaining client pid: 1450 (/private/var/containers/Bundle/Application/3F2B/WhatsApp.app/WhatsApp)
After 1.12s, these clients are still here:
remaining client pid: 1023 (/usr/libexec/backboardd)
SIGTERM: [1731150000]
remaining client pid: 812 (/private/var/db/com.apple.xpc.roleaccountd.staging/rolexd)
remaining client pid: 99 (/System/Library/PrivateFrameworks/X.framework/xd)
SIGTERM: [1732000000]
remaining client pid: 812 (/private/var/db/com.apple.xpc.roleaccountd.staging/rolexd)
SIGTERM: [1732600000]
";
    fn rules() -> VerifiedRules {
        let (bytes, key) = crate::rules::tests::fixture(1000);
        VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap()
    }
    fn write(
        dir: &Path,
        status: serde_json::Value,
        shutdown: Option<&str>,
        crashes: &[(&str, &str)],
    ) {
        std::fs::write(dir.join("status.json"), status.to_string()).unwrap();
        if let Some(text) = shutdown {
            std::fs::write(dir.join("shutdown.log"), text).unwrap();
        }
        std::fs::create_dir_all(dir.join("crash/Retired")).unwrap();
        for (name, text) in crashes {
            std::fs::write(dir.join("crash").join(name), text).unwrap();
        }
    }
    fn ips(name: &str, path: &str, at: &str) -> String {
        format!(
            "{{\"app_name\":\"{name}\",\"timestamp\":\"{at}\",\"bug_type\":\"309\",\"name\":\"{name}\"}}\n{{\"procName\":\"{name}\",\"procPath\":\"{path}\",\"exception\":{{\"type\":\"EXC_BAD_ACCESS\"}}}}"
        )
    }

    #[test]
    fn a_damaged_shutdown_log_line_is_skipped() {
        // Found by fuzzing: `)` before `(` once split the line backwards.
        let (entries, reboots) =
            parse_shutdown_log("remaining client pid: 1) (/usr/libexec/x\nSIGTERM: [1]\n");
        assert!(entries.is_empty());
        assert_eq!(reboots, 1);
    }
    #[test]
    fn reads_the_paths_of_ios_27_without_the_binary_uuid() {
        // iOS 27.0 (24A437): each path ends with its binary's UUID.
        let (entries, reboots) = parse_shutdown_log(
            "\t\tremaining client pid: 57 (/usr/libexec/remoted/45B145AB-CACC-36DD-B04B-3A1CDE8FEA1A)
\t\tremaining client pid: 0 (/kernel/99771081-F0A2-3AA5-A97F-3A3FCEE987C3)
\t\tremaining client pid: 812 (/private/var/db/com.apple.xpc.roleaccountd.staging/bh/7B9471E8-FF94-39C9-85A7-5AC1EBE8DD9A)
\t\tremaining client pid: 9 (/usr/libexec/45B145AB-CACC-36DD-B04B-3A1CDE8FEA1A.d)
SIGTERM: [1795700854] All buffers flushed
",
        );
        assert_eq!(reboots, 1);
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/usr/libexec/remoted",
                "/private/var/db/com.apple.xpc.roleaccountd.staging/bh",
                "/usr/libexec/45B145AB-CACC-36DD-B04B-3A1CDE8FEA1A.d",
            ]
        );
        assert_eq!(entries[0].at, Some(1795700854));
        assert_ne!(location(&entries[1].path), Location::Expected);
    }
    #[test]
    fn parses_shutdown_log_reboots_and_crash_reports() {
        let (entries, reboots) = parse_shutdown_log(SHUTDOWN);
        assert_eq!(reboots, 3);
        assert_eq!(entries.len(), 5);
        assert_eq!(
            entries[2].path,
            "/private/var/db/com.apple.xpc.roleaccountd.staging/rolexd"
        );
        assert_eq!(entries[2].at, Some(1732000000));
        let crash = parse_crash_report(&ips(
            "IMTranscoderAgent",
            "/System/Library/X/IMTranscoderAgent",
            "2026-11-20 10:10:10.00 +0100",
        ))
        .unwrap();
        assert_eq!(crash.name, "IMTranscoderAgent");
        assert_eq!(crash.at.as_deref(), Some("2026-11-20T10:10:10.00+01:00"));
        assert_eq!(
            parse_crash_report("{\"bug_type\":\"298\",\"name\":\"JetsamEvent\"}\n{}"),
            None
        );
        let legacy = parse_crash_report("Incident Identifier: X\nProcess:         bh [123]\nPath:            /private/var/tmp/bh\n").unwrap();
        assert_eq!(
            (legacy.name.as_str(), legacy.path.as_deref()),
            ("bh", Some("/private/var/tmp/bh"))
        );
        assert_eq!(location("/usr/libexec/backboardd"), Location::Expected);
        // A path alone is never the kernel: see the shutdown log test.
        assert_eq!(
            location("/kernel/C3774576-A524-30FC-A09E-5E55CB6475F1"),
            Location::Unrecognised
        );
        assert_eq!(
            location("/private/var/containers/Bundle/Application/A/X.app/X"),
            Location::Expected
        );
        assert_eq!(
            location("/private/var/db/x/rolexd"),
            Location::Suspicious("a system database folder")
        );
        assert_eq!(
            location("/System/../private/var/tmp/x"),
            Location::Suspicious("a disguised path")
        );
        assert_eq!(location("/Library/Unknown/x"), Location::Unrecognised);
        assert_eq!(location("/var/jb/usr/bin/sshd"), Location::Jailbreak);
        assert_eq!(
            location("/private/var/MobileAsset/AssetsV2/com_apple_MobileAsset_MobileSoftwareUpdate_UpdateBrain/a.asset/AssetData/com.apple.MobileSoftwareUpdate.UpdateBrainService.xpc/com.apple.MobileSoftwareUpdate.UpdateBrainService"),
            Location::Expected
        );
        assert_eq!(
            location("/private/preboot/AB12/jb-x1Y2/procursus/usr/libexec/x"),
            Location::Jailbreak
        );
        assert_eq!(
            location("/Applications/Sileo.app/Sileo"),
            Location::Jailbreak
        );
        assert_eq!(
            location("/private/preboot/Cryptexes/OS/usr/libexec/x"),
            Location::Expected
        );
        // Arguments never change where the program lives.
        assert_eq!(
            executable_of(
                "/private/var/containers/Bundle/Application/A/Some App.app/Some App -arg /../x"
            ),
            "/private/var/containers/Bundle/Application/A/Some App.app/Some App"
        );
        assert_eq!(
            executable_of("/usr/libexec/xpcproxy com.apple.x /private/var/db/y"),
            "/usr/libexec/xpcproxy"
        );
        assert!(sealed(
            "/System/Library/PrivateFrameworks/MobileBackup.framework/BackupAgent"
        ));
        assert!(!sealed("/private/var/tmp/BackupAgent"));
        assert!(!sealed("/Applications/Cydia.app/Cydia"));
    }
    #[test]
    fn executables_in_unusual_folders_are_detected_from_shutdown_log_and_crashes() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            serde_json::json!({"crashReports": {"status": "completed", "files": 3, "skipped": 0}, "sysdiagnose": {"status": "completed", "archive": "sysdiagnose_2026.11.24.tar.gz", "modified": 1732600000}}),
            Some(SHUTDOWN),
            &[
                (
                    "bh-2026-11-20-101010.ips",
                    &ips("bh", "/private/var/tmp/bh", "2026-11-20 10:10:10.00 +0100"),
                ),
                (
                    "WebContent-2026-11-20.ips",
                    &ips(
                        "com.apple.WebKit.WebContent",
                        "/System/Library/Frameworks/WebKit.framework/XPCServices/WebContent",
                        "2026-11-20 11:00:00.00 +0100",
                    ),
                ),
                ("JetsamEvent-2026-11-20.ips", "{\"bug_type\":\"298\"}\n{}"),
            ],
        );
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), true, &rules(), &mut report, &Default::default());
        let detected: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == "enigm.behavior.ios_process_unusual_location")
            .collect();
        assert_eq!(detected.len(), 2);
        let pegasus_like = detected
            .iter()
            .find(|f| f.evidence.contains("rolexd"))
            .unwrap();
        assert!(
            pegasus_like.evidence.contains(
                "delayed 2 reboot(s) in shutdown.log (2024-11-19T07:06:40Z, 2024-11-26T05:46:40Z)"
            ),
            "{}",
            pegasus_like.evidence
        );
        assert!(pegasus_like
            .evidence
            .contains("imitates an Apple system service"));
        assert_eq!(
            pegasus_like.timestamp.as_deref(),
            Some("2024-11-26T05:46:40Z")
        );
        assert!(detected
            .iter()
            .any(|f| f.evidence.starts_with("/private/var/tmp/bh")
                && f.evidence.contains("crashed 1 time(s)")));
        assert!(!report
            .findings
            .iter()
            .any(|f| f.evidence.contains("WhatsApp") || f.evidence.contains("backboardd")));
        let shutdown = report
            .checks
            .iter()
            .find(|c| c.id == "ios_shutdown_log")
            .unwrap();
        assert_eq!(shutdown.status, "completed");
        assert!(shutdown.detail.starts_with("3 reboot record(s) from 2024-11-09T11:00:00Z to 2024-11-26T05:46:40Z; 5 process(es)"), "{}", shutdown.detail);
        let crashes = report
            .checks
            .iter()
            .find(|c| c.id == "ios_crash_reports")
            .unwrap();
        assert!(crashes.detail.starts_with("2 crash report(s) from 2026-11-20T10:10:10.00+01:00 to 2026-11-20T11:00:00.00+01:00 read over USB (1 other"), "{}", crashes.detail);
    }
    #[test]
    fn processes_running_from_unusual_folders_are_detected_from_the_process_list() {
        let ps = "USER  UID  PID  PPID %CPU STARTED      TIME COMMAND
root    0    1     0  0.0 9:00AM   0:01.00 /sbin/launchd
mobile 501  300     1  0.0 9:00AM   0:00.10 /usr/libexec/backboardd
mobile 501  412     1  0.0 9:01AM   0:00.02 /private/var/containers/Bundle/Application/AB12/Some App.app/Some App -launchedBy x
root    0  666     1  0.0 9:02AM   0:00.01 /private/var/db/com.apple.xpc.roleaccountd.staging/msgacntd --daemon
mobile 501  700     1  0.0 9:03AM   0:00.01 /Library/Unknown/helper
root    0  800     1  0.0 9:04AM   0:00.01 /var/jb/usr/sbin/sshd -D
root    0    0     0  0.0 9:00AM   0:10.00 (kernel_task)
";
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            serde_json::json!({"crashReports": {"status": "completed", "files": 0, "skipped": 0}, "sysdiagnose": {"status": "completed", "archive": "sysdiagnose_2026.11.24.tar.gz", "modified": 1732600000}}),
            None,
            &[],
        );
        std::fs::write(dir.path().join("ps.txt"), ps).unwrap();
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), true, &rules(), &mut report, &Default::default());
        let unusual: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.category == "ios_unusual_process")
            .collect();
        // Only the process in a folder where code never runs; an unknown but
        // plausible folder in a full process list is not reported.
        assert_eq!(unusual.len(), 1);
        assert!(unusual[0].evidence.starts_with(
            "/private/var/db/com.apple.xpc.roleaccountd.staging/msgacntd: an executable ran from a system database folder"
        ));
        assert!(unusual[0]
            .evidence
            .contains("was running when the sysdiagnose was created"));
        assert!(!report
            .findings
            .iter()
            .any(|f| f.category == "ios_unrecognised_process"));
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "ios_running_processes")
            .unwrap();
        assert!(check.detail.starts_with("6 process(es) were running when the sysdiagnose was created on 2024-11-26T05:46:40Z"), "{}", check.detail);
        // A jailbreak: one finding for the phone, not one per program.
        let jailbreak: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.category == "ios_system_integrity")
            .collect();
        assert_eq!(jailbreak.len(), 1);
        assert_eq!(
            jailbreak[0].evidence,
            "System integrity: the iPhone is jailbroken: programs ran from a jailbreak's folders (/var/jb/usr/sbin/sshd)"
        );
    }
    #[test]
    fn repeated_imessage_parser_crashes_within_an_hour_are_a_review_point() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            serde_json::json!({"crashReports": {"status": "completed", "files": 3}, "sysdiagnose": {"status": "absent"}}),
            None,
            &[
                ("a.ips", &ips("MessagesBlastDoorService", "/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesBlastDoorService.xpc/MessagesBlastDoorService", "2026-11-20 10:00:00.00 +0000")),
                ("b.ips", &ips("IMTranscoderAgent", "/System/Library/PrivateFrameworks/IMTranscoding.framework/IMTranscoderAgent.app/IMTranscoderAgent", "2026-11-20 10:40:00.00 +0000")),
                ("c.ips", &ips("IMTranscoderAgent", "/System/Library/PrivateFrameworks/IMTranscoding.framework/IMTranscoderAgent.app/IMTranscoderAgent", "2026-11-22 09:00:00.00 +0000")),
            ],
        );
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), true, &rules(), &mut report, &Default::default());
        assert_eq!(report.findings.len(), 1);
        let f = &report.findings[0];
        assert_eq!(f.rule, "enigm.heuristic.ios_message_parser_crashes");
        assert!(f.evidence.starts_with("2 crashes of the services that process incoming iMessages (IMTranscoderAgent, MessagesBlastDoorService)"));
        let shutdown = report
            .checks
            .iter()
            .find(|c| c.id == "ios_shutdown_log")
            .unwrap();
        assert_eq!(shutdown.status, "skipped");
        assert!(shutdown.detail.contains("do not hold them"));
    }
    #[test]
    fn diagnostics_that_cannot_be_read_are_told_and_a_copy_without_them_is_not() {
        let root = tempfile::tempdir().unwrap();
        let checks = |dir: &Path, over_usb| {
            let mut report = Report::new("ios", 1);
            analyze(dir, over_usb, &rules(), &mut report, &Default::default());
            assert!(report.findings.is_empty());
            report.checks
        };
        let told = |checks: &[crate::model::Check]| {
            let mut ids: Vec<_> = checks.iter().map(|c| c.id.as_str()).collect();
            ids.sort_unstable();
            assert_eq!(
                ids,
                [
                    "ios_code_integrity",
                    "ios_crash_reports",
                    "ios_running_processes",
                    "ios_shutdown_log",
                    "ios_system_volume",
                    "ios_unified_log",
                ]
            );
            // The app's tests of the verdict and the PDF use these checks.
            let app = include_str!("../../../src/core/coverage.fixture.ts");
            for check in checks {
                assert_eq!(check.status, "failed", "{}", check.id);
                assert!(app.contains(&check.detail), "{}", check.detail);
            }
        };
        // A copy the person chose: there was nothing to read.
        assert!(checks(&root.path().join("none"), false).is_empty());
        // The phone was read in this scan and the folder is not there.
        told(&checks(&root.path().join("none"), true));
        let file = root.path().join("file");
        std::fs::write(&file, "x").unwrap();
        told(&checks(&file, true));
        told(&checks(&file, false));
        #[cfg(unix)]
        {
            // A link to diagnostics that would read as complete.
            let outside = tempfile::tempdir().unwrap();
            let status = r#"{"sysdiagnose":{"status":"absent"},"crashReports":{"status":"completed","files":0}}"#;
            std::fs::write(outside.path().join("status.json"), status).unwrap();
            std::fs::create_dir(outside.path().join("logarchive")).unwrap();
            let link = root.path().join("link");
            std::os::unix::fs::symlink(outside.path(), &link).unwrap();
            told(&checks(&link, true));
            assert!(outside.path().join("logarchive").is_dir());
        }
    }
    #[test]
    fn signed_process_and_path_indicators_match_and_missing_data_adds_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut report = Report::new("ios", 1);
        let none = dir.path().join("none");
        analyze(&none, false, &rules(), &mut report, &Default::default());
        assert!(report.findings.is_empty() && report.checks.is_empty());
        // Real Pegasus process name from the signed bundle.
        let bytes = include_bytes!("../../../src-tauri/resources/intelligence/bundle-v3.json");
        let key = include_bytes!("../../../src-tauri/resources/intelligence/public-key.bin");
        let release: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../intelligence/release.json")).unwrap();
        let signed =
            VerifiedRules::verify(bytes, key, release["issuedAt"].as_i64().unwrap(), 1).unwrap();
        let process = signed
            .rules()
            .iter()
            .find(|r| r.kind == Kind::ProcessName && r.value == "roleaccountd")
            .unwrap();
        write(
            dir.path(),
            serde_json::json!({"crashReports": {"status": "failed"}, "sysdiagnose": {"status": "completed"}}),
            Some("remaining client pid: 5 (/usr/libexec/roleaccountd)\nSIGTERM: [1732000000]\n"),
            &[],
        );
        // On Apple's sealed system volume the name is Apple's own program.
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), true, &signed, &mut report, &Default::default());
        assert!(!report.findings.iter().any(|f| f.rule == process.id));
        // Where Pegasus ran it.
        write(
            dir.path(),
            serde_json::json!({"crashReports": {"status": "failed"}, "sysdiagnose": {"status": "completed"}}),
            Some("remaining client pid: 5 (/private/var/db/com.apple.xpc.roleaccountd.staging/roleaccountd)\nSIGTERM: [1732000000]\n"),
            &[],
        );
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), true, &signed, &mut report, &Default::default());
        let hit = report
            .findings
            .iter()
            .find(|f| f.rule == process.id)
            .unwrap();
        assert!(hit.evidence.starts_with(
            "shutdown.log, process delaying a reboot on 2024-11-19T07:06:40Z: roleaccountd"
        ));
        assert!(hit.evidence.contains("— Pegasus"), "{}", hit.evidence);
        assert_eq!(
            report
                .checks
                .iter()
                .find(|c| c.id == "ios_crash_reports")
                .unwrap()
                .status,
            "failed"
        );
    }
    #[test]
    fn without_the_deep_check_its_checks_are_named_as_skipped() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            serde_json::json!({"crashReports": {"status": "completed", "files": 0, "skipped": 0}, "sysdiagnose": {"status": "absent"}}),
            None,
            &[],
        );
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), true, &rules(), &mut report, &Default::default());
        for id in [
            "ios_shutdown_log",
            "ios_running_processes",
            "ios_code_integrity",
            "ios_system_volume",
            "ios_unified_log",
        ] {
            let check = report.checks.iter().find(|c| c.id == id);
            assert_eq!(check.map(|c| c.status.as_str()), Some("skipped"), "{id}");
        }
        assert!(report
            .checks
            .iter()
            .find(|c| c.id == "ios_code_integrity")
            .unwrap()
            .detail
            .contains("deep check"));
        // Whatever else left them without a result is a gap: a sysdiagnose
        // that lacks what they read, one that could not be read, one the
        // phone was asked for and is not there, or no account of it at all.
        for status in [
            "completed",
            "no_shutdown_log",
            "failed",
            "timeout",
            "too_large",
            "missing",
            "",
        ] {
            write(
                dir.path(),
                serde_json::json!({"crashReports": {"status": "completed", "files": 0, "skipped": 0}, "sysdiagnose": {"status": status}}),
                None,
                &[],
            );
            if status.is_empty() {
                std::fs::remove_file(dir.path().join("status.json")).unwrap();
            }
            let mut report = Report::new("ios", 1);
            analyze(dir.path(), true, &rules(), &mut report, &Default::default());
            for id in [
                "ios_shutdown_log",
                "ios_running_processes",
                "ios_code_integrity",
                "ios_system_volume",
                "ios_unified_log",
            ] {
                let check = report.checks.iter().find(|c| c.id == id).unwrap();
                assert_eq!(check.status, "failed", "{status} {id}");
                assert!(!check.detail.contains("did not include"), "{status} {id}");
            }
        }
    }

    #[test]
    fn only_apple_services_staged_by_launchd_are_expected_there() {
        let staging = "/private/var/db/com.apple.xpc.roleaccountd.staging";
        for apple in [
            "exec/16777222.111202533.xpc/com.apple.NRD.UpdateBrainService",
            "exec/16777226.111202533.xpc/NRDUpdateBrainLibrary.dylib",
        ] {
            assert_eq!(
                location(&format!("{staging}/{apple}")),
                Location::Expected,
                "{apple}"
            );
        }
        // Pegasus's own names, and anything not shaped like launchd's staging.
        for other in [
            "bh",
            "rolexd",
            "msgacntd",
            "exec/bh",
            "exec/1.2.xpc/bh",
            "exec/abc.xpc/com.apple.x",
            "exec/1.2.xpc/sub/com.apple.x",
            "exec/1.2.xpc/",
        ] {
            assert!(
                matches!(
                    location(&format!("{staging}/{other}")),
                    Location::Suspicious(_)
                ),
                "{other}"
            );
        }
    }

    #[test]
    fn the_kernel_itself_in_shutdown_log_is_not_a_process_to_report() {
        let log = "remaining client pid: 0 (/kernel/C3774576-A524-30FC-A09E-5E55CB6475F1)\n\
                   remaining client pid: 1023 (/usr/libexec/backboardd)\n\
                   SIGTERM: [1732000000]\n\
                   remaining client pid: 812 (/kernel/C3774576-A524-30FC-A09E-5E55CB6475F1)\n\
                   remaining client pid: 0 (/kernel/not-a-uuid)\n\
                   SIGTERM: [1732000100]\n";
        let (entries, reboots) = parse_shutdown_log(log);
        assert_eq!(reboots, 2);
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        // Process 0 with the kernel's UUID is the kernel: left out.
        assert_eq!(
            paths,
            ["/usr/libexec/backboardd", "/kernel", "/kernel/not-a-uuid"]
        );
        // Anything else posing as it is still reported (the UUID that
        // follows every path since iOS 27 is not part of the program).
        assert_eq!(location(paths[1]), Location::Unrecognised);
        assert_eq!(location(paths[2]), Location::Unrecognised);
    }
}
