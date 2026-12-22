//! Signs that code which is neither Apple's nor an installed app's ran on an
//! iPhone, read from its sysdiagnose. They follow from how iOS works, not from
//! published indicators, so they also apply to spyware nobody has described:
//!
//! - every process is signed, and the kernel stops one whose code stops
//!   matching its signature (`taskinfo.txt`: the signing state of each one);
//! - App Store apps cannot start other programs (`taskinfo.txt`: the process
//!   that started each one);
//! - code runs only from Apple's system and from installed apps, and every
//!   instruction a process runs lies in a program or library it has loaded
//!   (`spindump-nosymbols.txt`: what each process was running, and the
//!   libraries it had loaded, sampled for a few seconds);
//! - the system volume is sealed and read-only (`mount.txt`).
//!
//! Exploits and implants break these rules: injected code runs outside every
//! loaded image, implants run from data folders, a jailbreak unseals the
//! system. Each rule was measured on ordinary phones, where none of them
//! holds: they are reported as detections, except where an ordinary use (a
//! developer's app, a jailbreak by the owner) explains them.
use crate::{
    ios_diagnostics::{finding, location, sealed, Location},
    model::{bounded, Report},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const MAX_TASKINFO_BYTES: u64 = 128 * 1024 * 1024;
const MAX_SPINDUMP_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MOUNT_BYTES: u64 = 1024 * 1024;
const MAX_PROCESSES: usize = 10_000;
const MAX_IMAGES: usize = 2_000;

// Code-signing flags of a process (XNU `cs_blobs.h`).
const CS_VALID: u32 = 0x1;
const CS_ADHOC: u32 = 0x2;
const CS_GET_TASK_ALLOW: u32 = 0x4;
const CS_HARD: u32 = 0x100;
const CS_KILL: u32 = 0x200;
const CS_ENFORCEMENT: u32 = 0x1000;
const CS_PLATFORM_BINARY: u32 = 0x400_0000;
const CS_DEBUGGED: u32 = 0x1000_0000;

/// A running process as `taskinfo` describes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Task {
    pub name: String,
    pub pid: u32,
    /// The process that started it (1 is `launchd`).
    pub parent: Option<u32>,
    /// Its unique ID, which grows with each process the phone starts, so
    /// that a parent started after it is another process with a reused ID.
    pub unique: Option<u64>,
    /// Code-signing flags; `None` when the line is missing or unreadable.
    pub flags: Option<u32>,
}
impl Task {
    fn has(&self, flag: u32) -> bool {
        self.flags.is_some_and(|f| f & flag != 0)
    }
    fn platform(&self) -> bool {
        self.has(CS_PLATFORM_BINARY)
    }
}

/// `name [pid]`, possibly followed by the process's state, as in
/// `TikTok [5736] (suspended)`. The name may itself contain brackets.
fn name_and_pid(header: &str) -> Option<(&str, u32)> {
    header.rmatch_indices(" [").find_map(|(at, _)| {
        let rest = &header[at + 2..];
        let end = rest.find(']')?;
        let pid = rest[..end].parse().ok()?;
        let after = rest[end + 1..].trim();
        (after.is_empty() || (after.starts_with('(') && after.ends_with(')')))
            .then_some((&header[..at], pid))
    })
}

/// `taskinfo.txt`: one block per process, starting `process: "name" [pid]`,
/// with `unique ID/version: 81 / 273, parent: 1 / 1 / 1` and
/// `cs_flags (0x26003301): valid hard kill …` lines.
pub fn parse_taskinfo(text: &str) -> Vec<Task> {
    let mut tasks: Vec<Task> = Vec::new();
    // Whether the lines read belong to the last process listed: those after
    // a header that cannot be read belong to none.
    let mut current = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("process: ") {
            if tasks.len() >= MAX_PROCESSES {
                break;
            }
            current = false;
            let Some((name, pid)) = name_and_pid(rest.trim()) else {
                continue;
            };
            tasks.push(Task {
                name: bounded(name.trim_matches('"'), 200),
                pid,
                ..Task::default()
            });
            current = true;
            continue;
        }
        let Some(task) = tasks.last_mut().filter(|_| current) else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("unique ID/version:") {
            task.unique = rest.split_whitespace().next().and_then(|u| u.parse().ok());
            task.parent = line
                .split_once("parent:")
                .and_then(|(_, p)| p.split_whitespace().next())
                .and_then(|p| p.parse().ok());
        } else if let Some(rest) = line.strip_prefix("cs_flags (0x") {
            task.flags = rest
                .split_once(')')
                .and_then(|(hex, _)| u32::from_str_radix(hex, 16).ok());
        }
    }
    tasks
}

/// A process as the spindump sampled it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sample {
    pub name: String,
    pub pid: u32,
    pub path: Option<String>,
    pub identifier: Option<String>,
    /// Paths of the libraries it had loaded (programs and libraries whose
    /// path the spindump names; it leaves many unnamed).
    pub images: Vec<String>,
    /// Addresses of the frames it was running in user space that lie in no
    /// loaded image, each once (the first few).
    pub unbacked_at: Vec<u64>,
    /// Where the system libraries it lists lie in memory (start and end).
    /// iOS maps its shared libraries at the same addresses in every process
    /// that uses the same copy of them.
    pub libraries_at: Vec<(u64, u64)>,
}

/// The spindump's header: which iOS ran (`OS Version: iPhone OS 27.0 …`).
pub fn spindump_ios_major(text: &str) -> Option<u32> {
    text.lines()
        .take(60)
        .find_map(|l| l.strip_prefix("OS Version:"))
        .and_then(|v| v.split_once(" OS ").map(|(_, rest)| rest))
        .and_then(|v| v.split(['.', ' ']).next())
        .and_then(|v| v.parse().ok())
}

/// `spindump-nosymbols.txt`: one block per process, starting at a
/// `Process:          name [pid]` line, with `Path:` and `Identifier:`
/// fields, its threads' frames (`8  ??? (Image + 123) [0x…]`, kernel frames
/// marked `*`) and a `Binary Images:` list (`0x… - 0x… name <UUID> /path`).
pub fn parse_spindump(text: &str) -> Vec<Sample> {
    let mut samples: Vec<Sample> = Vec::new();
    let mut in_images = false;
    let mut current = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Process:") {
            in_images = false;
            current = false;
            if samples.len() >= MAX_PROCESSES {
                break;
            }
            let Some((name, pid)) = name_and_pid(rest.trim()) else {
                continue;
            };
            samples.push(Sample {
                name: bounded(name, 200),
                pid,
                ..Sample::default()
            });
            current = true;
            continue;
        }
        let Some(sample) = samples.last_mut().filter(|_| current) else {
            continue;
        };
        if let Some(path) = line.strip_prefix("Path:") {
            let path = path.trim();
            if path.starts_with('/') {
                sample.path = Some(bounded(path, 1024));
            }
        } else if let Some(id) = line.strip_prefix("Identifier:") {
            sample.identifier = Some(bounded(id.trim(), 255));
        } else if line.trim_start().starts_with("Binary Images:") {
            in_images = true;
        } else if line.trim().is_empty() {
            in_images = false;
        } else if in_images {
            add_image(sample, line.trim_start());
        } else if let Some(address) = unbacked_frame(line) {
            if !sample.unbacked_at.contains(&address) && sample.unbacked_at.len() < 64 {
                sample.unbacked_at.push(address);
            }
        }
    }
    samples
}
/// One line of a process's `Binary Images:` list. Kernel images are marked
/// `*`; images without a path are many and ordinary (the spindump does not
/// name every image).
fn add_image(sample: &mut Sample, entry: &str) {
    if entry.starts_with('*') || sample.images.len() >= MAX_IMAGES {
        return;
    }
    if let Some(path) = entry
        .split_once('>')
        .map(|(_, rest)| rest.trim())
        .filter(|p| p.starts_with('/'))
    {
        sample.images.push(bounded(path, 1024));
        if let Some(range) = library_range(entry) {
            sample.libraries_at.push(range);
        }
    }
}
/// A user-space frame that lies in no loaded image, `8  ??? [0x1a2b3c]`,
/// with its address. Frames in an image read `??? (Name + 12) [0x…]` or
/// `??? (<UUID> + 12) [0x…]`; kernel frames start with `*`.
fn unbacked_frame(line: &str) -> Option<u64> {
    let rest = line
        .trim_start()
        .split_once(char::is_whitespace)
        .filter(|(count, _)| !count.is_empty() && count.bytes().all(|c| c.is_ascii_digit()))
        .map(|(_, rest)| rest.trim_start())?;
    let address = rest
        .strip_prefix("??? [0x")
        .and_then(|a| a.split(']').next())
        .and_then(|a| u64::from_str_radix(a, 16).ok())?;
    code_address(address).then_some(address)
}
/// Where a system library of the shared cache lies: `0x1b2832000 -
/// 0x1b287769f  libdispatch.dylib <UUID> /usr/lib/system/libdispatch.dylib`.
/// Only Apple's libraries, from the shared region upwards, with both ends.
fn library_range(entry: &str) -> Option<(u64, u64)> {
    let mut words = entry.split_whitespace();
    let hex = |w: Option<&str>| {
        w.and_then(|w| w.strip_prefix("0x"))
            .and_then(|w| u64::from_str_radix(w, 16).ok())
    };
    let start = hex(words.next())?;
    let _dash = words.next().filter(|w| *w == "-")?;
    let end = hex(words.next())?;
    let path = entry.split_once('>')?.1.trim();
    let apple = ["/usr/lib/", "/System/Library/"]
        .iter()
        .any(|p| path.starts_with(p));
    (apple && start >= SHARED_REGION && end > start).then_some((start, end))
}
/// Where iOS maps its shared libraries on 64-bit iPhones.
const SHARED_REGION: u64 = 0x1_8000_0000;
/// The addresses iOS reserves for Apple's shared cache in every process,
/// the same in all of them: nothing of a process's own (its heap, code an
/// attack brings) is ever mapped there. In Apple's xnu the region starts at
/// 0x180000000 and is 0x180000000 bytes long since iOS 17.4
/// (`SHARED_REGION_SIZE_ARM64`), 0x100000000 before. A frame inside it is
/// in a library of the cache that spindump did not name: different
/// processes show such frames a few kilobytes apart, which only shared code
/// can do. Where the version is unknown or 17, the smaller region is used,
/// which never covers a process's own memory.
fn shared_region(ios: Option<u32>) -> std::ops::Range<u64> {
    let size = if ios.is_some_and(|major| major >= 18) {
        0x1_8000_0000
    } else {
        0x1_0000_0000
    };
    SHARED_REGION..SHARED_REGION + size
}

/// Whether an address can hold an instruction a process ran: on an iPhone
/// every instruction is four bytes and aligned, and a process's memory lies
/// below 2^47. Anything else (zero, which ends a broken stack walk, an odd
/// value, a pointer still carrying its signature bits) is a stack walk gone
/// astray, not code.
fn code_address(address: u64) -> bool {
    (0x1000..1 << 47).contains(&address) && address.is_multiple_of(4)
}

/// One line of `mount.txt`: `/dev/disk2s1 on / (apfs, sealed, local, read-only)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub point: String,
    pub options: Vec<String>,
}
pub fn parse_mounts(text: &str) -> Vec<Mount> {
    text.lines()
        .take(500)
        .filter_map(|line| {
            let (rest, options) = line.trim_end().strip_suffix(')')?.rsplit_once(" (")?;
            let (_, point) = rest.split_once(" on ")?;
            Some(Mount {
                point: bounded(point, 1024),
                options: options.split(',').map(|o| o.trim().to_string()).collect(),
            })
        })
        .collect()
}

/// WebKit's web content processes compile JavaScript to code at run time,
/// which spindump shows outside every image.
fn compiles_code(sample: &Sample) -> bool {
    // tailspind and spindump record every process's stacks, the sysdiagnose
    // included, while it is being made: their own stack is caught mid-way.
    matches!(sample.name.as_str(), "tailspind" | "spindump")
        || sample.name.contains("WebKit")
        || sample.name.contains("WebContent")
        || sample
            .path
            .as_deref()
            .is_some_and(|p| p.contains("WebKit") || p.contains("WebContent"))
}
/// The same process in `taskinfo` and in the spindump: the same process ID
/// and a name that agrees. The spindump may show an app's display name
/// (`MobileTimer (Clock)`), or the name of the executable when `taskinfo`
/// gives the service's (`com.apple.NeighborhoodActivityConduitService`).
fn same_process(task: &Task, sample: &Sample) -> bool {
    task.pid == sample.pid
        && (task.name == sample.name
            || sample
                .name
                .strip_prefix(task.name.as_str())
                .is_some_and(|rest| rest.starts_with(" ("))
            || task
                .name
                .strip_suffix(sample.name.as_str())
                .is_some_and(|rest| rest.ends_with('.'))
            || sample
                .path
                .as_deref()
                .and_then(|p| p.rsplit('/').next())
                .is_some_and(|executable| executable == task.name))
}
fn app_bundle(path: &str) -> Option<&str> {
    let at = path.find(".app/")?;
    path.starts_with("/private/var/containers/Bundle/Application/")
        .then_some(&path[..at + 4])
        .or_else(|| {
            path.starts_with("/var/containers/Bundle/Application/")
                .then_some(&path[..at + 4])
        })
}

/// A library loaded from outside the system: the processes that loaded it
/// and, from the system log, its entries and the first and last of them.
#[derive(Default)]
struct Loaded {
    by: BTreeSet<String>,
    logged: Option<(u64, String, String)>,
}

/// What the integrity checks found that belongs in the jailbreak finding,
/// written by `ios_diagnostics`.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Facts that the system was modified, as for a jailbreak.
    pub jailbreak: Vec<String>,
    /// Programs that ran from a jailbreak's folders, seen here.
    pub jailbreak_paths: Vec<String>,
    /// Names of the programs that ran from Apple's system volume.
    pub programs: BTreeSet<String>,
}

/// The integrity files of a sysdiagnose, read once.
#[derive(Default)]
pub struct Evidence {
    tasks: Vec<Task>,
    samples: Vec<Sample>,
    mounts: Vec<Mount>,
    ios: Option<u32>,
}
impl Evidence {
    pub fn read(dir: &Path) -> Self {
        let read =
            |name: &str, limit: u64| crate::ios_diagnostics::read_bounded(&dir.join(name), limit);
        let spindump = read("spindump-nosymbols.txt", MAX_SPINDUMP_BYTES);
        Self {
            tasks: read("taskinfo.txt", MAX_TASKINFO_BYTES)
                .map(|t| parse_taskinfo(&t))
                .unwrap_or_default(),
            samples: spindump.as_deref().map(parse_spindump).unwrap_or_default(),
            mounts: read("mount.txt", MAX_MOUNT_BYTES)
                .map(|t| parse_mounts(&t))
                .unwrap_or_default(),
            ios: spindump.as_deref().and_then(spindump_ios_major),
        }
    }
    /// Where the kernel says each running program is. The list of processes
    /// (`ps`) shows only what a program calls itself.
    pub fn program_paths(&self) -> BTreeSet<&str> {
        self.samples
            .iter()
            .filter_map(|s| s.path.as_deref())
            .collect()
    }
    /// Names of the processes whose program was not seen and whose signature
    /// is not Apple's: only their name can be compared with published ones.
    pub fn names_without_path(&self) -> BTreeSet<&str> {
        let by_pid: BTreeMap<u32, &Sample> = self.samples.iter().map(|s| (s.pid, s)).collect();
        self.tasks
            .iter()
            .filter(|t| t.flags.is_some_and(|f| f != 0) && !t.platform())
            .filter(|t| {
                !by_pid
                    .get(&t.pid)
                    .is_some_and(|s| s.path.is_some() && same_process(t, s))
            })
            .map(|t| t.name.as_str())
            .collect()
    }
    /// What the code check did not have to read.
    fn missing(&self) -> Vec<&'static str> {
        let most = |known: usize| known * 2 >= self.tasks.len() && known > 0;
        let mut missing = Vec::new();
        if !most(self.tasks.iter().filter(|t| t.flags.is_some()).count()) {
            missing.push("code signatures");
        }
        if !most(self.tasks.iter().filter(|t| t.parent.is_some()).count()) {
            missing.push("which process started each one");
        }
        if self.samples.is_empty() {
            missing.push("the code they were running");
        }
        missing
    }
}

/// What the files of the sysdiagnose say about the running processes.
struct Scene<'a> {
    tasks: &'a [Task],
    samples: &'a [Sample],
    by_pid: BTreeMap<u32, &'a Sample>,
    tasks_by_pid: BTreeMap<u32, &'a Task>,
    created: Option<String>,
}
impl<'a> Scene<'a> {
    fn new(tasks: &'a [Task], samples: &'a [Sample], created: Option<String>) -> Self {
        Self {
            tasks,
            samples,
            by_pid: samples.iter().map(|s| (s.pid, s)).collect(),
            tasks_by_pid: tasks.iter().map(|t| (t.pid, t)).collect(),
            created,
        }
    }
    /// The spindump's sample of a process of `taskinfo` (`same_process`:
    /// process IDs can be reused between the two).
    fn sample_of(&self, task: &Task) -> Option<&'a Sample> {
        self.by_pid
            .get(&task.pid)
            .copied()
            .filter(|s| same_process(task, s))
    }
    fn path_of(&self, task: &Task) -> Option<String> {
        self.sample_of(task).and_then(|s| s.path.clone())
    }
    /// Whether a sampled process is Apple's: its signature says so, or, when
    /// `taskinfo` does not list it, its path is on the sealed system volume.
    fn platform(&self, sample: &Sample) -> bool {
        match self
            .tasks_by_pid
            .get(&sample.pid)
            .filter(|t| same_process(t, sample))
        {
            Some(task) => task.platform(),
            None => sample.path.as_deref().is_some_and(sealed),
        }
    }
    fn detection(
        &self,
        rule: &str,
        category: &str,
        evidence: &str,
        limitation: &str,
    ) -> crate::model::Finding {
        finding(
            rule,
            category,
            "high",
            "medium",
            evidence,
            self.created.clone(),
            limitation,
            REINFECTION,
        )
    }
}
const REINFECTION: &str = "Do not reset or update the phone yet: preserve the report and contact a qualified incident responder or a support organisation for people targeted by surveillance. A reboot interrupts most mercenary spyware but does not remove the means of reinfection.";
fn room(report: &Report) -> bool {
    report.findings.len() < 500
}
fn subject(what: &str) -> Option<String> {
    Some(bounded(&format!("process {what}"), 300))
}

/// Adds the findings and checks of the integrity files to `report`.
/// `libraries` are the libraries the system log shows loaded from outside the system (path, the processes that loaded
/// them, entries, first and last), `created` when the sysdiagnose was made,
/// `jailbroken` whether programs ran from a jailbreak's folders.
pub fn analyze(
    evidence: &Evidence,
    report: &mut Report,
    libraries: &[crate::unified::Library],
    created: Option<String>,
    jailbroken: bool,
) -> Outcome {
    let Evidence {
        tasks,
        samples,
        mounts,
        ios,
    } = evidence;
    let ios = *ios;
    let scene = Scene::new(tasks, samples, created);
    let mut outcome = Outcome {
        programs: system_programs(samples),
        ..Outcome::default()
    };
    let root = mounts.iter().find(|m| m.point == "/");
    let changed = root
        .map(|root| volume_changes(root, ios))
        .unwrap_or_default();
    // A jailbreak, seen anywhere, explains code-signing turned off: the
    // owner may have done it, so it is one review point, not detections.
    let jailbreak_folders = jailbroken
        || samples
            .iter()
            .any(|s| s.images.iter().any(|i| location(i) == Location::Jailbreak))
        || libraries
            .iter()
            .any(|l| location(&l.path) == Location::Jailbreak);
    let mut signs = signing(
        &scene,
        report,
        jailbreak_folders || !changed.is_empty(),
        &mut outcome,
    );
    signs += started_by_apps(&scene, report, &mut outcome);
    let developer_apps = developer_apps(&scene);
    signs += system_signature(&scene, report);
    signs += code_outside_images(&scene, ios, report);
    let images: BTreeSet<&str> = samples
        .iter()
        .flat_map(|s| s.images.iter().map(String::as_str))
        .collect();
    signs += libraries_from_data(&scene, libraries, report, &mut outcome);
    for path in developer_apps.iter().take(20) {
        if !room(report) {
            break;
        }
        let mut item = finding(
            "enigm.heuristic.ios_development_app",
            "ios_development_app",
            "medium",
            "low",
            &format!("{path}: an app signed for development was running; such apps are installed from a computer, not from the App Store"),
            scene.created.clone(),
            "Review point: developers install their own apps this way, and some tools install apps from outside the App Store like this. Stalkerware installed by someone with access to the phone can arrive the same way.",
            "If you did not install this app from a computer yourself, keep the report and ask an expert to review the phone before deleting it; then change your Apple Account password.",
        );
        item.subject = subject(path);
        report.findings.push(item);
    }
    if root.is_some() {
        // Before the signing fact, which follows from it.
        for (at, fact) in changed.iter().enumerate() {
            outcome.jailbreak.insert(at, fact.to_string());
        }
        report.check(
            "ios_system_volume",
            "completed",
            if changed.is_empty() {
                "The system volume was sealed and read-only, as on every unmodified iPhone."
            } else {
                "The system volume was modified: it was not sealed and read-only."
            },
        );
    }
    if !tasks.is_empty() || !samples.is_empty() {
        let missing = evidence.missing();
        let gap = if missing.is_empty() {
            String::new()
        } else {
            format!(" This sysdiagnose did not say: {}.", missing.join(", "))
        };
        report.check(
            "ios_code_integrity",
            // Skipped is for a scan without the deep check: this one had a
            // sysdiagnose, and could not read all of it.
            if missing.is_empty() {
                "completed"
            } else {
                "failed"
            },
            &format!(
                "{} running processes checked: their code signature, which process started each one, the code {} of them were running and the {} libraries they had loaded. {signs} sign(s) of code that is neither Apple's nor an installed app's.{gap}",
                tasks.len(),
                samples.len(),
                images.len()
            ),
        );
    }
    outcome
}

/// Names of the programs that ran from Apple's system volume.
fn system_programs(samples: &[Sample]) -> BTreeSet<String> {
    samples
        .iter()
        .filter_map(|s| s.path.as_deref())
        .filter(|p| sealed(p))
        .filter_map(|p| p.rsplit('/').next())
        .filter(|n| !n.is_empty())
        .map(|n| bounded(n, 200))
        .collect()
}
/// How the system volume differs from an unmodified iPhone's: sealed and
/// read-only (sealed since iOS 15; older versions do not say so).
fn volume_changes(root: &Mount, ios: Option<u32>) -> Vec<&'static str> {
    let has = |o: &str| root.options.iter().any(|x| x == o);
    let mut changed = Vec::new();
    if !has("read-only") {
        changed.push("the system volume was mounted writable, which only a jailbreak does");
    }
    if ios.is_some_and(|v| v >= 15) && !has("sealed") {
        changed.push("the system volume was not sealed, which only a jailbreak does");
    }
    changed
}
/// What is wrong with a process's signing, given its flags; nothing for an
/// app in development, which may be debugged from a computer.
fn signing_facts(task: &Task, path: Option<&str>) -> Vec<&'static str> {
    let mut facts = Vec::new();
    if !task.platform() && task.has(CS_GET_TASK_ALLOW) {
        return facts;
    }
    if !task.has(CS_VALID) {
        facts.push("its code no longer matched its signature, yet it kept running");
    }
    if !(task.has(CS_HARD) && task.has(CS_KILL) && task.has(CS_ENFORCEMENT)) {
        facts.push("the kernel's code-signing enforcement was off for it");
    }
    if task.has(CS_DEBUGGED) {
        facts.push(
            "a debugger had taken control of it, which iOS allows only for apps in development",
        );
    }
    if task.has(CS_ADHOC) && path.is_some_and(|p| !sealed(p)) {
        facts.push(
            "it was signed ad hoc, without a certificate, which iOS allows only for its own system",
        );
    }
    facts
}
/// Signing: on every iPhone the kernel enforces it for every process. On a
/// jailbroken one the anomalies are one fact of the jailbreak finding.
fn signing(scene: &Scene, report: &mut Report, jailbroken: bool, outcome: &mut Outcome) -> usize {
    let unsigned: Vec<(String, Vec<&str>)> = scene
        .tasks
        .iter()
        // Zero is a process the kernel is still starting or ending.
        .filter(|t| t.pid != 0 && t.flags.is_some_and(|f| f != 0))
        .filter_map(|task| {
            let path = scene.path_of(task);
            if path
                .as_deref()
                .is_some_and(|p| location(p) == Location::Jailbreak)
            {
                return None;
            }
            let facts = signing_facts(task, path.as_deref());
            (!facts.is_empty()).then(|| (path.unwrap_or_else(|| task.name.clone()), facts))
        })
        .collect();
    if jailbroken {
        if !unsigned.is_empty() {
            outcome.jailbreak.push(format!(
                "the kernel's code-signing protections were off for {} process(es)",
                unsigned.len()
            ));
        }
        return 0;
    }
    let mut signs = 0;
    for (shown, facts) in unsigned.into_iter().take(20) {
        if !room(report) {
            break;
        }
        signs += 1;
        let mut item = scene.detection(
            "enigm.behavior.ios_code_signing_bypassed",
            "ios_code_signing_bypassed",
            &format!("{shown}: {}", facts.join("; ")),
            "Behavioural detection: no published indicator names this process. iOS stops any process whose code does not match its signature; only an exploit of the system, or a jailbreak, keeps such a process running.",
        );
        item.subject = subject(&shown);
        report.findings.push(item);
    }
    signs
}
/// Programs started by an app: App Store apps cannot start others.
fn started_by_apps(scene: &Scene, report: &mut Report, outcome: &mut Outcome) -> usize {
    let mut signs = 0;
    for task in scene.tasks {
        let Some(parent) = task
            .parent
            .filter(|p| *p > 1)
            .and_then(|p| scene.tasks_by_pid.get(&p))
        else {
            continue;
        };
        if parent.platform() || parent.flags.is_none_or(|f| f == 0) || !room(report) {
            continue;
        }
        // A parent started after the process is another one that reused
        // the ID of the one that started it.
        if let (Some(parent_unique), Some(unique)) = (parent.unique, task.unique) {
            if parent_unique >= unique {
                continue;
            }
        }
        let (Some(child_path), Some(parent_path)) = (scene.path_of(task), scene.path_of(parent))
        else {
            continue;
        };
        // Its own extension, inside its own bundle, is the app's business.
        if app_bundle(&parent_path).is_some_and(|b| child_path.starts_with(b)) {
            continue;
        }
        if location(&child_path) == Location::Jailbreak
            || location(&parent_path) == Location::Jailbreak
        {
            outcome.jailbreak_paths.push(child_path);
            continue;
        }
        signs += 1;
        let mut item = scene.detection(
            "enigm.behavior.ios_process_started_by_app",
            "ios_process_started_by_app",
            &format!("{child_path}: started by the app {parent_path}; App Store apps cannot start other programs"),
            "Behavioural detection: no published indicator names this process. Only Apple's system starts programs on an iPhone; an app that does has escaped the limits iOS sets for apps.",
        );
        item.subject = subject(&child_path);
        report.findings.push(item);
    }
    signs
}
/// Apps signed for development that were running: installed from a computer.
fn developer_apps(scene: &Scene) -> BTreeSet<String> {
    scene
        .tasks
        .iter()
        .filter(|t| !t.platform() && t.has(CS_GET_TASK_ALLOW))
        .filter_map(|t| scene.path_of(t))
        .filter(|p| app_bundle(p).is_some())
        .collect()
}
/// Apple's own signature on an app that is not Apple's.
fn system_signature(scene: &Scene, report: &mut Report) -> usize {
    let mut signs = staged_without_signature(scene, report);
    for task in scene.tasks.iter().filter(|t| t.platform()) {
        let Some(sample) = scene.sample_of(task) else {
            continue;
        };
        let (Some(path), Some(identifier)) = (sample.path.as_deref(), sample.identifier.as_deref())
        else {
            continue;
        };
        if app_bundle(path).is_none() || identifier.starts_with("com.apple.") || !room(report) {
            continue;
        }
        signs += 1;
        let mut item = scene.detection(
            "enigm.behavior.ios_app_with_system_signature",
            "ios_code_signing_bypassed",
            &format!("{path} ({identifier}): an app that is not Apple's ran with the signature of Apple's own system"),
            "Behavioural detection: no published indicator names this app. Only Apple's system and Apple's own apps carry this signature; an app that has it was installed by exploiting iOS.",
        );
        item.subject = subject(path);
        report.findings.push(item);
    }
    signs
}
/// A running process where launchd stages Apple's own services, without
/// Apple's system signature: something posing as an Apple update service.
fn staged_without_signature(scene: &Scene, report: &mut Report) -> usize {
    let mut signs = 0;
    for task in scene
        .tasks
        .iter()
        // Zero is a process the kernel is still starting or ending.
        .filter(|t| t.pid != 0 && t.flags.is_some_and(|f| f != 0) && !t.platform())
    {
        let Some(path) = scene.sample_of(task).and_then(|s| s.path.as_deref()) else {
            continue;
        };
        if !crate::ios_diagnostics::staged_apple_service(path) || !room(report) {
            continue;
        }
        signs += 1;
        let mut item = scene.detection(
            "enigm.behavior.ios_staged_service_without_apple_signature",
            "ios_code_signing_bypassed",
            &format!("{path}: a program ran where iOS stages Apple's own services, without Apple's system signature"),
            "Behavioural detection: no published indicator names this program. iOS places only Apple's signed services in this folder; spyware has hidden in it before.",
        );
        item.subject = subject(path);
        report.findings.push(item);
    }
    signs
}
/// Code running outside every program and library loaded: in memory no
/// file on the phone holds, as code injected by an exploit is. One address
/// alone is a point to review: a stack walk that goes astray for one frame
/// gives the same picture, more so in a process caught mid-way through
/// handling the buttons that start the sysdiagnose (SpringBoard). Injected
/// code that runs shows at two places or more.
fn code_outside_images(scene: &Scene, ios: Option<u32>, report: &mut Report) -> usize {
    let mut signs = 0;
    // A frame the sysdiagnose did not name can still lie in one of Apple's
    // shared libraries: another process names the library at that address.
    let mut libraries: Vec<(u64, u64)> = scene
        .samples
        .iter()
        .flat_map(|s| s.libraries_at.iter().copied())
        .collect();
    libraries.sort_unstable();
    libraries.dedup();
    let region = shared_region(ios);
    let in_library = |a: u64| {
        region.contains(&a)
            || libraries
                .iter()
                .any(|(start, end)| (*start..=*end).contains(&a))
    };
    for sample in scene.samples.iter() {
        let outside: Vec<u64> = sample
            .unbacked_at
            .iter()
            .copied()
            .filter(|a| !in_library(*a))
            .collect();
        if outside.is_empty() || !scene.platform(sample) || compiles_code(sample) || !room(report) {
            continue;
        }
        let shown = sample.path.clone().unwrap_or_else(|| sample.name.clone());
        let at = outside
            .iter()
            .take(3)
            .map(|a| format!("0x{a:x}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut item = if outside.len() >= 2 {
            signs += 1;
            scene.detection(
                "enigm.behavior.ios_code_outside_loaded_images",
                "ios_injected_code",
                &format!(
                    "{shown}: an Apple process was running code that is in none of the programs and libraries it had loaded, at {} addresses ({at})",
                    outside.len()
                ),
                "Behavioural detection: no published indicator names this code. On an iPhone, code runs only from signed programs and libraries; code outside them in an Apple process is how exploits run code they have injected.",
            )
        } else {
            finding(
                "enigm.heuristic.ios_code_outside_loaded_images",
                "ios_frame_outside_images",
                "medium",
                "low",
                &format!(
                    "{shown}: one frame of an Apple process lay outside the programs and libraries it had loaded ({at})"
                ),
                scene.created.clone(),
                "Review point: a single frame outside every library is most often the phone's own record of the stack going astray for one step, not code. Code injected by an exploit shows at several places.",
                "Run the check again later. If it appears again, or in other Apple processes, keep the report and ask an expert to review the phone before resetting or updating it.",
            )
        };
        item.subject = subject(&shown);
        report.findings.push(item);
    }
    signs
}
/// Libraries from folders where iOS keeps no code, or a jailbreak's, by path:
/// the processes that loaded them, from the spindump and the system log.
fn unusual_libraries(
    samples: &[Sample],
    libraries: &[crate::unified::Library],
) -> BTreeMap<String, Loaded> {
    let unusual = |path: &str| {
        matches!(
            location(path),
            Location::Suspicious(_) | Location::Jailbreak
        )
    };
    let mut loaded: BTreeMap<String, Loaded> = BTreeMap::new();
    for sample in samples {
        let by = sample.path.clone().unwrap_or_else(|| sample.name.clone());
        // The program itself is among its images: it is a process, judged
        // as one, not a library it loaded.
        let own = sample.path.as_deref();
        for image in sample
            .images
            .iter()
            .filter(|i| unusual(i) && Some(i.as_str()) != own)
        {
            let entry = loaded.entry(image.clone()).or_default();
            if entry.by.len() < 5 {
                entry.by.insert(by.clone());
            }
        }
    }
    for library in libraries.iter().filter(|l| unusual(&l.path)) {
        let entry = loaded.entry(library.path.clone()).or_default();
        for process in library.processes.iter().take(5) {
            if entry.by.len() < 5 {
                entry.by.insert(process.clone());
            }
        }
        entry.logged = Some((library.entries, library.first.clone(), library.last.clone()));
    }
    loaded
}
/// Libraries loaded from folders where iOS keeps no code.
fn libraries_from_data(
    scene: &Scene,
    libraries: &[crate::unified::Library],
    report: &mut Report,
    outcome: &mut Outcome,
) -> usize {
    let mut signs = 0;
    for (path, Loaded { by, logged }) in &unusual_libraries(scene.samples, libraries) {
        let what = match location(path) {
            Location::Suspicious(what) => what,
            _ => {
                outcome.jailbreak_paths.push(path.clone());
                continue;
            }
        };
        if !room(report) {
            break;
        }
        let mut facts = Vec::new();
        if !by.is_empty() {
            facts.push(format!(
                "loaded by {}",
                by.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        if let Some((entries, first, last)) = logged {
            facts.push(format!(
                "wrote {entries} entries to the system log from {first} to {last}"
            ));
        }
        signs += 1;
        let mut item = scene.detection(
            "enigm.behavior.ios_library_unusual_location",
            "ios_injected_code",
            &format!("{path}: a library was loaded from {what}, where iOS and App Store apps never keep code; {}", facts.join("; ")),
            "Behavioural detection: no published indicator names this library. Spyware that hides inside other processes loads its code from such folders; jailbreak tools can too.",
        );
        if let Some((_, _, last)) = logged {
            item.timestamp = Some(last.clone());
        }
        item.subject = Some(bounded(&format!("library {path}"), 300));
        report.findings.push(item);
    }
    signs
}

#[cfg(test)]
mod tests {
    use super::*;

    const TASKINFO: &str = "process: \"launchd\" [1]\nunique ID/version: 1 / 1, parent: 0 / 0 / 0\ncs_flags (0x26003301): valid hard kill enforcement require_lv dyld_platform platform_binary signed\n\nprocess: \"Camera\" [700]\nunique ID/version: 700 / 9, parent: 1 / 1 / 1\ncs_flags (0x26003301): valid hard kill enforcement require_lv dyld_platform platform_binary signed\n\nprocess: \"WhatsApp\" [800]\nunique ID/version: 800 / 3, parent: 1 / 1 / 1\ncs_flags (0x22007301): valid hard kill enforcement require_lv entitlements_validated dyld_platform signed\n\nprocess: \"ps\" [900]\nunique ID/version: 900 / 3, parent: 850 / 850 / 1\ncs_flags (0x26003301): valid hard kill enforcement require_lv dyld_platform platform_binary signed\nprocess: \"sysdiagnosed\" [850]\nunique ID/version: 850 / 3, parent: 1 / 1 / 1\ncs_flags (0x26003301): valid hard kill enforcement require_lv dyld_platform platform_binary signed\n";

    fn spindump(extra: &str) -> String {
        format!(
            "Date/Time:        2026-11-28 16:59:35.167 +0100\nOS Version:       iPhone OS 27.0 (Build 24A437)\n\nProcess:          launchd [1]\nPath:             /sbin/launchd\n\n  Thread 0x1    8 samples\n  8  ??? (dyld + 21860) [0x184b6d564]\n   *8  ??? [0xfffffff0270b8ba0] (running)\n\n  Binary Images:\n           0x1020fc000 -                ???  launchd <4388D937-4D35-306E-AA1F-847581693329>  /sbin/launchd\n   *0xfffffe000ab7c000 - 0xfffffe000b46ffff  ??? (27.0.0) <99771081-F0A2-3AA5-A97F-3A3FCEE987C3>__TEXT_EXEC\n\nProcess:          Camera [700]\nPath:             /private/var/containers/Bundle/Application/AA/Camera.app/Camera\nIdentifier:       com.apple.camera\n\nProcess:          WhatsApp [800]\nPath:             /private/var/containers/Bundle/Application/BB/WhatsApp.app/WhatsApp\nIdentifier:       net.whatsapp.WhatsApp\n\n  Thread 0x2    8 samples\n  8  ??? (<4C4C4461-5555-3144-A1A6-644A00A41ED2> + 12) [0x10d084000]\n\n  Binary Images:\n           0x10d084000 -                ???  ??? <4C4C4461-5555-3144-A1A6-644A00A41ED2>\n           0x184b68000 -        0x184c1adef  dyld <CFC65043-D9C1-3C10-A176-4808DBD463B5>  /usr/lib/dyld\n\nProcess:          ps [900]\nPath:             /bin/ps\n\nProcess:          sysdiagnosed [850]\nPath:             /usr/libexec/sysdiagnosed\n{extra}"
        )
    }

    fn run(
        taskinfo: &str,
        spindump: &str,
        mounts: &str,
        libraries: &[crate::unified::Library],
    ) -> (Report, Outcome) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("taskinfo.txt"), taskinfo).unwrap();
        std::fs::write(dir.path().join("spindump-nosymbols.txt"), spindump).unwrap();
        std::fs::write(dir.path().join("mount.txt"), mounts).unwrap();
        let mut report = Report::new("ios", 1);
        let outcome = analyze(
            &Evidence::read(dir.path()),
            &mut report,
            libraries,
            Some("2026-11-28T16:59:34Z".into()),
            false,
        );
        (report, outcome)
    }
    const MOUNTS: &str = "com.apple.os.update-3ACF@/dev/disk2s1 on / (apfs, sealed, local, nosuid, read-only, journaled)\n/dev/disk2s2 on /private/var (apfs, local, nodev, nosuid, journaled, noatime, protect)\n";

    #[test]
    fn a_sysdiagnose_without_its_parts_is_not_a_complete_check() {
        let check = |taskinfo: &str, spindump: &str| {
            let (report, _) = run(taskinfo, spindump, MOUNTS, &[]);
            let check = report
                .checks
                .into_iter()
                .find(|c| c.id == "ios_code_integrity")
                .unwrap();
            (check.status, check.detail)
        };
        assert_eq!(check(TASKINFO, &spindump("")).0, "completed");
        let (status, detail) = check(TASKINFO, "");
        assert_eq!(status, "failed");
        assert!(
            detail.ends_with("did not say: the code they were running."),
            "{detail}"
        );
        let unsigned: String = TASKINFO
            .lines()
            .filter(|l| !l.contains("cs_flags"))
            .map(|l| format!("{l}\n"))
            .collect();
        let (status, detail) = check(&unsigned, &spindump(""));
        assert_eq!(status, "failed", "{detail}");
        assert!(detail.contains("code signatures"), "{detail}");
    }
    #[test]
    fn a_program_is_not_its_own_library() {
        // A program outside the system lists itself among its images; the
        // process rules judge it, the library rule must not count it again.
        let staged = "/private/var/db/com.apple.xpc.roleaccountd.staging/exec/1.2.xpc/helper";
        let extra = format!(
            "\nProcess:          helper [990]\nPath:             {staged}\n\n  Binary Images:\n           0x100000000 -        0x100004000  helper <11111111-2222-3333-4444-555555555555>  {staged}\n"
        );
        let (report, _) = run(TASKINFO, &spindump(&extra), MOUNTS, &[]);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == "enigm.behavior.ios_library_unusual_location"),
            "{:?}",
            report
                .findings
                .iter()
                .map(|f| &f.evidence)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn parses_the_files_of_a_real_sysdiagnose() {
        let tasks = parse_taskinfo(TASKINFO);
        assert_eq!(tasks.len(), 5);
        assert_eq!(
            tasks[0],
            Task {
                name: "launchd".into(),
                pid: 1,
                parent: Some(0),
                unique: Some(1),
                flags: Some(0x2600_3301)
            }
        );
        assert!(tasks[1].platform() && !tasks[2].platform());
        assert_eq!(tasks[3].parent, Some(850));
        let samples = parse_spindump(&spindump(""));
        assert_eq!(spindump_ios_major(&spindump("")), Some(27));
        assert_eq!(samples.len(), 5);
        // The kernel frame and the kernel image are not the process's code;
        // images the spindump leaves unnamed are ordinary.
        assert!(samples[0].unbacked_at.is_empty());
        assert_eq!(samples[0].images, vec!["/sbin/launchd"]);
        assert_eq!(samples[2].images, vec!["/usr/lib/dyld"]);
        assert_eq!(
            samples[2].identifier.as_deref(),
            Some("net.whatsapp.WhatsApp")
        );
        let mounts = parse_mounts(MOUNTS);
        assert_eq!(mounts[0].point, "/");
        assert!(mounts[0].options.contains(&"sealed".to_string()));
    }

    #[test]
    fn an_ordinary_phone_gives_no_finding() {
        let (report, outcome) = run(TASKINFO, &spindump(""), MOUNTS, &[]);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(outcome.jailbreak.is_empty() && outcome.jailbreak_paths.is_empty());
        let check = |id: &str| {
            report
                .checks
                .iter()
                .find(|c| c.id == id)
                .map(|c| c.detail.clone())
        };
        assert!(check("ios_code_integrity")
            .unwrap()
            .starts_with("5 running processes checked"));
        assert!(check("ios_code_integrity").unwrap().contains("0 sign(s)"));
        assert!(check("ios_system_volume")
            .unwrap()
            .starts_with("The system volume was sealed"));
    }

    #[test]
    fn detects_what_ios_never_allows() {
        let taskinfo = format!(
            "{TASKINFO}process: \"bh\" [901]\nunique ID/version: 901 / 3, parent: 800 / 800 / 1\ncs_flags (0x26003300): hard kill\nprocess: \"imagent\" [902]\nunique ID/version: 902 / 3, parent: 1 / 1 / 1\ncs_flags (0x36003301): valid hard kill debugged platform_binary\nprocess: \"Helper\" [903]\nunique ID/version: 903 / 3, parent: 1 / 1 / 1\ncs_flags (0x26003301): platform_binary\n"
        );
        let extra = "\nProcess:          bh [901]\nPath:             /private/var/tmp/bh\n\nProcess:          imagent [902]\nPath:             /System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent\n\n  Thread 0x3    8 samples\n  8  ??? (libsystem_pthread.dylib + 2332) [0x184c1b91c]\n    8  ??? [0x302a4c000]\n      8  ??? [0x302a4c010]\n\n  Binary Images:\n           0x184c1b000 -        0x184c26f7f  libsystem_pthread.dylib <B8939ED8-A6EF-3354-B958-AC22F6FD4731> /usr/lib/system/libsystem_pthread.dylib\n           0x2b0000000 -        0x2b0010000  libhide.dylib <B8939ED8-A6EF-3354-B958-AC22F6FD4732> /private/var/db/com.apple.xpc.roleaccountd.staging/libhide.dylib\n\nProcess:          Helper [903]\nPath:             /private/var/containers/Bundle/Application/CC/Helper.app/Helper\nIdentifier:       com.example.helper\n";
        let libraries = [crate::unified::Library {
            path: "/private/var/db/com.apple.xpc.roleaccountd.staging/libhide.dylib".into(),
            processes: vec!["/usr/sbin/mediaserverd".into()],
            entries: 40,
            first: "2026-11-27T10:00:00Z".into(),
            last: "2026-11-28T10:00:00Z".into(),
        }];
        let (report, _) = run(&taskinfo, &spindump(extra), MOUNTS, &libraries);
        let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        for rule in [
            "enigm.behavior.ios_code_signing_bypassed",
            "enigm.behavior.ios_process_started_by_app",
            "enigm.behavior.ios_app_with_system_signature",
            "enigm.behavior.ios_code_outside_loaded_images",
            "enigm.behavior.ios_library_unusual_location",
        ] {
            assert!(rules.contains(&rule), "{rule} missing from {rules:?}");
        }
        let evidence = |rule: &str| {
            report
                .findings
                .iter()
                .filter(|f| f.rule == rule)
                .map(|f| f.evidence.as_str())
                .collect::<Vec<_>>()
        };
        assert!(evidence("enigm.behavior.ios_code_signing_bypassed")
            .iter()
            .any(|e| e.starts_with("/private/var/tmp/bh: its code no longer matched")));
        assert!(evidence("enigm.behavior.ios_code_signing_bypassed")
            .iter()
            .any(|e| e.contains("imagent: a debugger had taken control")));
        assert_eq!(
            evidence("enigm.behavior.ios_process_started_by_app"),
            vec!["/private/var/tmp/bh: started by the app /private/var/containers/Bundle/Application/BB/WhatsApp.app/WhatsApp; App Store apps cannot start other programs"]
        );
        assert!(evidence("enigm.behavior.ios_code_outside_loaded_images")[0]
            .ends_with("at 2 addresses (0x302a4c000, 0x302a4c010)"));
        let library = evidence("enigm.behavior.ios_library_unusual_location")[0];
        assert!(
            library.contains("a library was loaded from a system database folder"),
            "{library}"
        );
        assert!(library.contains("loaded by /System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent, /usr/sbin/mediaserverd"), "{library}");
        assert!(library.contains(
            "wrote 40 entries to the system log from 2026-11-27T10:00:00Z to 2026-11-28T10:00:00Z"
        ));
        // The finding about a process groups with others about it.
        assert!(report.findings.iter().all(|f| f.subject.is_some()));
    }

    #[test]
    fn a_developer_app_is_a_review_point_and_its_debugger_is_not_an_attack() {
        let taskinfo = format!(
            "{TASKINFO}process: \"MyApp\" [904]\nunique ID/version: 904 / 3, parent: 1 / 1 / 1\ncs_flags (0x30000005): valid get_task_allow debugged signed\n"
        );
        let extra = "\nProcess:          MyApp [904]\nPath:             /private/var/containers/Bundle/Application/DD/MyApp.app/MyApp\nIdentifier:       com.me.myapp\n";
        let (report, _) = run(&taskinfo, &spindump(extra), MOUNTS, &[]);
        let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(rules, vec!["enigm.heuristic.ios_development_app"]);
    }

    #[test]
    fn web_content_compiles_code_and_jailbreak_folders_go_to_the_jailbreak_finding() {
        let taskinfo = format!(
            "{TASKINFO}process: \"com.apple.WebKit.WebContent\" [905]\nunique ID/version: 905 / 3, parent: 1 / 1 / 1\ncs_flags (0x26003301): valid hard kill enforcement platform_binary signed\nprocess: \"jbd\" [906]\nunique ID/version: 906 / 3, parent: 1 / 1 / 1\ncs_flags (0x36000003): valid adhoc debugged platform_binary signed\nprocess: \"SpringBoard\" [907]\nunique ID/version: 907 / 3, parent: 1 / 1 / 1\ncs_flags (0x36003301): valid hard kill enforcement debugged platform_binary signed\n"
        );
        let extra = "\nProcess:          com.apple.WebKit.WebContent [905]\nPath:             /private/preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.WebContent.xpc/com.apple.WebKit.WebContent\n\n  Thread 0x4    8 samples\n  8  ??? [0x302a4c000]\n\nProcess:          jbd [906]\nPath:             /var/jb/basebin/jbd\n\n  Binary Images:\n           0x2b0000000 -        0x2b0010000  TweakInject.dylib <B8939ED8-A6EF-3354-B958-AC22F6FD4733> /var/jb/usr/lib/TweakInject.dylib\n";
        let mounts = "/dev/disk0s1s8 on / (apfs, local, journaled)\n";
        let (report, outcome) = run(&taskinfo, &spindump(extra), mounts, &[]);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(
            outcome.jailbreak_paths,
            vec!["/var/jb/usr/lib/TweakInject.dylib"]
        );
        assert_eq!(
            outcome.jailbreak,
            vec![
                "the system volume was mounted writable, which only a jailbreak does",
                "the system volume was not sealed, which only a jailbreak does",
                "the kernel's code-signing protections were off for 1 process(es)",
            ]
        );
        let volume = report
            .checks
            .iter()
            .find(|c| c.id == "ios_system_volume")
            .unwrap();
        assert!(volume.detail.starts_with("The system volume was modified"));
    }

    #[test]
    fn reads_suspended_processes_and_never_gives_a_process_the_lines_of_another() {
        assert_eq!(
            name_and_pid("TikTok [5736] (suspended)"),
            Some(("TikTok", 5736))
        );
        assert_eq!(
            name_and_pid("TachyonJ2ktAbExperiment (Meet) [12]"),
            Some(("TachyonJ2ktAbExperiment (Meet)", 12))
        );
        assert_eq!(name_and_pid("odd [name] [7]"), Some(("odd [name]", 7)));
        assert_eq!(name_and_pid("x [7] trailing"), None);
        let text = "Process:          launchd [1]\nPath:             /sbin/launchd\n\nProcess:          TikTok [5736] (suspended)\nPath:             /private/var/containers/Bundle/Application/A/TikTok.app/TikTok\nIdentifier:       com.zhiliaoapp.musically\n\nProcess:          broken header\nPath:             /private/var/tmp/x\nIdentifier:       com.x\n\n  Binary Images:\n           0x1 - 0x2  x <B8939ED8-A6EF-3354-B958-AC22F6FD4732> /private/var/tmp/x.dylib\n";
        let samples = parse_spindump(text);
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].path.as_deref(), Some("/sbin/launchd"));
        assert_eq!(samples[0].identifier, None);
        assert_eq!(samples[1].name, "TikTok");
        assert_eq!(
            samples[1].identifier.as_deref(),
            Some("com.zhiliaoapp.musically")
        );
        assert!(samples[1].images.is_empty());
        let tasks = parse_taskinfo("process: \"a\" [1]\ncs_flags (0x1): valid\nprocess: broken\ncs_flags (0x26003301): platform_binary\n");
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].flags, Some(1));
    }

    #[test]
    fn hostile_files_are_read_within_bounds() {
        assert!(parse_taskinfo("process: \"x\" [notanumber]\ncs_flags (0xZZ): valid\n").is_empty());
        let tasks = parse_taskinfo("process: \"x\" [5]\ncs_flags (0xZZ): valid\n");
        assert_eq!(tasks[0].flags, None);
        let many = "process: \"x\" [5]\n".repeat(MAX_PROCESSES + 10);
        assert_eq!(parse_taskinfo(&many).len(), MAX_PROCESSES);
        assert_eq!(unbacked_frame("  8  ??? [0x0]"), None);
        assert_eq!(unbacked_frame("  *8  ??? [0x2a0c41000]"), None);
        assert_eq!(unbacked_frame("  <patched truncated backtrace>"), None);
        assert_eq!(
            unbacked_frame("      8  ??? [0x2a0c41000]"),
            Some(0x2a0c41000)
        );
        // Not an instruction: misaligned, or a pointer with its signature.
        assert_eq!(unbacked_frame("  1  ??? [0x2a0c41003]"), None);
        assert_eq!(unbacked_frame("  1  ??? [0x8b1e00019c9f3a48]"), None);
        assert_eq!(unbacked_frame("  1  ??? [0x1000000280a1c040]"), None);
        assert!(parse_mounts("garbage\n( on )\n").is_empty());
        // Unknown flags are not judged.
        let (report, _) = run(
            "process: \"x\" [5]\nunique ID/version: 5 / 1, parent: 1 / 1 / 1\n",
            "",
            "",
            &[],
        );
        assert!(report.findings.is_empty());
    }

    #[test]
    fn one_frame_outside_every_library_is_a_point_to_review() {
        // SpringBoard caught mid-way through the buttons that start the
        // sysdiagnose: one frame of its stack walk lands nowhere.
        let extra = "\nProcess:          SpringBoard [37]\nPath:             /System/Library/CoreServices/SpringBoard.app/SpringBoard\n\n  Thread 0x7    1 sample\n  1  ??? (libsystem_pthread.dylib + 2332) [0x184c1b91c]\n    1  ??? [0x302a4c000]\n      1  ??? (libsystem_kernel.dylib + 16392) [0x23a434008]\n\n  Thread 0x8    8 samples\n  8  ??? [0x302a4c000]\n\n  Binary Images:\n           0x184c1b000 -        0x184c26f7f  libsystem_pthread.dylib <B8939ED8-A6EF-3354-B958-AC22F6FD4731> /usr/lib/system/libsystem_pthread.dylib\n";
        let taskinfo = format!(
            "{TASKINFO}process: \"SpringBoard\" [37]\nunique ID/version: 37 / 141, parent: 1 / 1 / 1\ncs_flags (0x26003301): valid hard kill enforcement require_lv dyld_platform platform_binary signed\n"
        );
        let (report, _) = run(&taskinfo, &spindump(extra), MOUNTS, &[]);
        let found: Vec<(&str, &str)> = report
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.severity.as_str()))
            .collect();
        assert_eq!(
            found,
            vec![("enigm.heuristic.ios_code_outside_loaded_images", "medium")]
        );
        assert!(report.findings[0].evidence.ends_with("(0x302a4c000)"));
        assert!(report
            .checks
            .iter()
            .any(|c| c.id == "ios_code_integrity" && c.detail.contains(" 0 sign(s)")));
    }

    #[test]
    fn a_parent_started_after_its_child_reused_the_id() {
        // The program was started by a process long gone; an app that
        // started later was given the same ID.
        let taskinfo = format!(
            "{TASKINFO}process: \"mobileassetd\" [901]\nunique ID/version: 650 / 3, parent: 800 / 1 / 1\ncs_flags (0x26003301): valid hard kill enforcement require_lv dyld_platform platform_binary signed\n"
        );
        let extra =
            "\nProcess:          mobileassetd [901]\nPath:             /usr/libexec/mobileassetd\n";
        let (report, _) = run(&taskinfo, &spindump(extra), MOUNTS, &[]);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[test]
    fn a_process_still_starting_has_no_signature_to_judge() {
        let taskinfo = format!(
            "{TASKINFO}process: \"com.apple.NRD.UpdateBrainService\" [904]\nunique ID/version: 904 / 3, parent: 1 / 1 / 1\ncs_flags (0x0):\n"
        );
        let extra = "\nProcess:          com.apple.NRD.UpdateBrainService [904]\nPath:             /private/var/db/com.apple.xpc.roleaccountd.staging/exec/16777222.111202533.xpc/com.apple.NRD.UpdateBrainService\n";
        let (report, _) = run(&taskinfo, &spindump(extra), MOUNTS, &[]);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }

    #[test]
    fn a_frame_in_a_system_library_another_process_names_is_apples_code() {
        // Seven Apple processes each show one frame the sysdiagnose did not
        // name; all of them lie in libraries of the shared cache that other
        // processes list. A frame in a process's memory stays a review point.
        let mut extra = String::new();
        let mut taskinfo = TASKINFO.to_string();
        for (i, at) in [
            0x184c1b9a0u64,
            0x184c78010,
            0x1851b6100,
            0x184cd9200,
            0x302a4c000,
        ]
        .iter()
        .enumerate()
        {
            let pid = 950 + i;
            extra += &format!("\nProcess:          daemon{i} [{pid}]\nPath:             /usr/libexec/daemon{i}\n\n  Thread 0x9    1 sample\n  1  ??? [0x{at:x}]\n");
            taskinfo += &format!("process: \"daemon{i}\" [{pid}]\nunique ID/version: {pid} / 1, parent: 1 / 1 / 1\ncs_flags (0x26003301): valid hard kill enforcement require_lv dyld_platform platform_binary signed\n");
        }
        extra += "\nProcess:          lister [990]\nPath:             /usr/libexec/lister\n\n  Binary Images:\n           0x184c1b000 -        0x184c26f7f  libsystem_pthread.dylib <B8939ED8-A6EF-3354-B958-AC22F6FD4731> /usr/lib/system/libsystem_pthread.dylib\n           0x184c78000 -        0x184cd8fff  libxpc.dylib <B8939ED8-A6EF-3354-B958-AC22F6FD4735> /usr/lib/system/libxpc.dylib\n           0x1851b6000 -        0x18560ffff  Foundation <B8939ED8-A6EF-3354-B958-AC22F6FD4736> /System/Library/Frameworks/Foundation.framework/Foundation\n           0x184cd9000 -        0x1851b5fff  CoreFoundation <B8939ED8-A6EF-3354-B958-AC22F6FD4737> /System/Library/Frameworks/CoreFoundation.framework/CoreFoundation\n";
        let (report, _) = run(&taskinfo, &spindump(&extra), MOUNTS, &[]);
        let found: Vec<&str> = report
            .findings
            .iter()
            .map(|f| f.evidence.as_str())
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("/usr/libexec/daemon4:") && found[0].ends_with("(0x302a4c000)"),
            "{found:?}"
        );
    }

    /// Processes with frames at `frames` (one process per slice), plus a
    /// process listing two libraries of the shared cache at its two ends.
    fn frames_in(frames: &[&[u64]]) -> Vec<String> {
        let mut extra = String::new();
        let mut taskinfo = TASKINFO.to_string();
        for (i, process) in frames.iter().enumerate() {
            let pid = 950 + i;
            extra += &format!("\nProcess:          daemon{i} [{pid}]\nPath:             /usr/libexec/daemon{i}\n\n  Thread 0x9    1 sample\n");
            for at in process.iter() {
                extra += &format!("  1  ??? [0x{at:x}]\n");
            }
            taskinfo += &format!("process: \"daemon{i}\" [{pid}]\nunique ID/version: {pid} / 1, parent: 1 / 1 / 1\ncs_flags (0x26003301): valid hard kill enforcement require_lv dyld_platform platform_binary signed\n");
        }
        extra += "\nProcess:          lister [990]\nPath:             /usr/libexec/lister\n\n  Binary Images:\n           0x184c1b000 -        0x184c26f7f  libsystem_pthread.dylib <B8939ED8-A6EF-3354-B958-AC22F6FD4731> /usr/lib/system/libsystem_pthread.dylib\n           0x2c119e000 -        0x2c11baf7f  libswiftCore.dylib <B8939ED8-A6EF-3354-B958-AC22F6FD4738> /usr/lib/swift/libswiftCore.dylib\n";
        let (report, _) = run(&taskinfo, &spindump(&extra), MOUNTS, &[]);
        report.findings.iter().map(|f| f.evidence.clone()).collect()
    }

    #[test]
    fn frames_in_libraries_of_the_shared_cache_that_no_process_names_are_apples_code() {
        // As on a real iPhone on iOS 26.5: two processes with two such frames
        // and others with one, some a few kilobytes apart in different
        // processes, all between the cache's lowest and highest library.
        let found = frames_in(&[
            &[0x1ea6de520, 0x1f26485c0],
            &[0x1d26d96b0, 0x1a273b610],
            &[0x1ea60b3d0],
            &[0x1d2670650],
            &[0x25272e2c0],
            &[0x2e2636930],
        ]);
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn code_outside_the_shared_cache_is_still_found() {
        // Above the cache (where a process's own memory lies): two frames are
        // a detection, one a point to review.
        let found = frames_in(&[&[0x302a4c000, 0x302b10000], &[0x303000040]]);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found
            .iter()
            .any(|f| f.starts_with("/usr/libexec/daemon0:") && f.contains("at 2 addresses")));
        assert!(found
            .iter()
            .any(|f| f.starts_with("/usr/libexec/daemon1:") && f.ends_with("(0x303000040)")));
    }

    #[test]
    fn the_shared_region_follows_the_size_of_each_ios() {
        assert_eq!(shared_region(Some(27)), 0x1_8000_0000..0x3_0000_0000);
        assert_eq!(shared_region(Some(18)), 0x1_8000_0000..0x3_0000_0000);
        assert_eq!(shared_region(Some(17)), 0x1_8000_0000..0x2_8000_0000);
        assert_eq!(shared_region(None), 0x1_8000_0000..0x2_8000_0000);
    }

    #[test]
    fn a_library_range_is_read_only_for_apples_shared_libraries() {
        assert_eq!(library_range("0x1b2832000 -        0x1b287769f  libdispatch.dylib <67F50546-FC75-37F1-B3BD-5397CAA54F63> /usr/lib/system/libdispatch.dylib"), Some((0x1b2832000, 0x1b287769f)));
        // An app's own code, a library outside the shared region, no end.
        assert_eq!(library_range("0x1b2832000 -        0x1b287769f  Helper <67F50546-FC75-37F1-B3BD-5397CAA54F63> /private/var/containers/Bundle/Application/A/Helper.app/Helper"), None);
        assert_eq!(library_range("0x10051c000 -        0x10052ffff  Plugin <67F50546-FC75-37F1-B3BD-5397CAA54F63> /System/Library/Frameworks/X.framework/X"), None);
        assert_eq!(library_range("0x1020fc000 -                ???  launchd <4388D937-4D35-306E-AA1F-847581693329>  /sbin/launchd"), None);
    }
}
