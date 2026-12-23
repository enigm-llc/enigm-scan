use crate::{adb, engines::Catalog, process};
use enigm_scan_core::fresh_file;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU8},
    time::Duration,
};
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub id: String,
    pub platform: String,
    pub authorized: bool,
    #[serde(default)]
    pub needs_trust: bool,
    #[serde(default)]
    pub name: Option<String>,
    /// USB link speed in bit/s reported by the host's USB multiplexer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usb_speed: Option<u64>,
    /// Why a present phone cannot be used yet (for example, the host has no
    /// permission to open it). Absent when there is nothing to report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue: Option<String>,
}
fn valid_id(id: &str) -> bool {
    id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.:".contains(&c))
}
pub fn devices(
    catalog: &Catalog,
    platform: &str,
    work: &Path,
    cancel: &AtomicBool,
    adb_session: Option<&adb::Session>,
) -> Result<Vec<Device>, String> {
    if platform == "ios" && catalog.available("ios-usb") {
        let (program, _) = catalog.resolve("ios-usb")?;
        let out = process::run(
            &program,
            &["list".into()],
            work,
            cancel,
            // Startup (unpacking and loading the adapter's libraries) happens
            // before Python's separate 12-second USB deadline starts. On a Mac
            // that checks every freshly unpacked library, startup alone was
            // measured at about 45 s, so leave it ample room.
            Duration::from_secs(180),
            process::Policy::Iphone,
        )
        .map_err(|error| {
            if error == "engine_timeout" {
                if work.join("ios-discovery-started").is_file() {
                    "ios_discovery_timeout".to_string()
                } else {
                    "ios_startup_timeout".to_string()
                }
            } else {
                error
            }
        })?;
        if out.code == Some(80) {
            return Err("ios_discovery_timeout".into());
        }
        if out.code != Some(0) {
            return Err("ios_transport_unavailable".into());
        }
        let devices: Vec<Device> =
            serde_json::from_slice(&out.stdout).map_err(|_| "device_enumeration_failed")?;
        if devices.len() > 32
            || devices.iter().any(|d| {
                !valid_id(&d.id)
                    || d.platform != "ios"
                    || d.name.as_ref().is_some_and(|s| s.len() > 320)
                    || d.usb_speed
                        .is_some_and(|speed| speed == 0 || speed > 100_000_000_000)
            })
        {
            return Err("device_enumeration_failed".into());
        }
        return Ok(devices);
    }
    let (tool, args) = match platform {
        "android" => ("adb", vec!["devices".into(), "-l".into()]),
        "ios" => ("idevice_id", vec!["-l".into()]),
        _ => return Err("invalid_device".into()),
    };
    let out = if platform == "android" {
        adb_session.ok_or("adb_session_required")?.run(
            catalog,
            &args,
            work,
            cancel,
            Duration::from_secs(15),
        )?
    } else {
        let (program, _) = catalog.resolve(tool)?;
        process::run(
            &program,
            &args,
            work,
            cancel,
            Duration::from_secs(15),
            process::Policy::Iphone,
        )?
    };
    if out.code != Some(0) {
        return Err("device_enumeration_failed".into());
    }
    let text = String::from_utf8(out.stdout).map_err(|_| "device_enumeration_failed")?;
    Ok(parse_devices(platform, &text))
}
fn parse_devices(platform: &str, text: &str) -> Vec<Device> {
    text.lines()
        .filter_map(|line| {
            let parts: Vec<_> = line.split_whitespace().collect();
            let id = *parts.first()?;
            if !valid_id(id) || id == "List" || id.starts_with('*') {
                return None;
            }
            // ADB reports a phone in several states while it negotiates the
            // key: every one of them means "plugged in", so none is dropped.
            let (authorized, issue) = if platform == "android" {
                match *parts.get(1)? {
                    "device" => (true, None),
                    "unauthorized" | "authorizing" | "connecting" | "offline" => (false, None),
                    // Windows: the app's own USB session cannot prove that
                    // only it can open this phone's interface.
                    "no" if parts.get(2) == Some(&"exclusive") => {
                        (false, Some("usb_not_exclusive".to_string()))
                    }
                    // "no permissions (...)": the host may not open the USB device.
                    "no" => (false, Some("usb_permission".to_string())),
                    _ => return None,
                }
            } else {
                (true, None)
            };
            Some(Device {
                id: id.into(),
                platform: platform.into(),
                authorized,
                needs_trust: false,
                name: parts
                    .iter()
                    .find_map(|part| part.strip_prefix("model:"))
                    .map(|name| name.replace('_', " ")),
                usb_speed: None,
                issue,
            })
        })
        .take(32)
        .collect()
}
/// What the person chose for one acquisition.
#[derive(Default)]
pub struct Options<'a> {
    /// The iPhone backup is encrypted and its password will be supplied.
    pub password_supplied: bool,
    /// iPhone: observe its traffic; Android: read its open connections.
    pub capture_network: bool,
    /// iPhone: wait, after Trust, for the owner to start a sysdiagnose.
    pub deep_check: bool,
    /// Set when the owner continues without the deep check.
    pub skip_deep_check: Option<&'a AtomicBool>,
    /// iPhone paired while searching: after Trust, hold the copy until
    /// Start. `START_HOLD`, or `START_DEEP` while the owner prepares the deep
    /// check, then `START_COPY` or `START_COPY_WITH_NETWORK`.
    pub start: Option<&'a AtomicU8>,
}
pub const START_HOLD: u8 = 0;
pub const START_COPY: u8 = 1;
pub const START_COPY_WITH_NETWORK: u8 = 2;
pub const START_DEEP: u8 = 3;
/// What the adapter reads for each `start` value (`start_choice` in
/// scripts/engines/ios_entry.py).
fn start_word(choice: u8) -> &'static [u8] {
    match choice {
        START_COPY => b"no-network",
        START_COPY_WITH_NETWORK => b"network",
        START_DEEP => b"deep",
        _ => b"hold",
    }
}
/// Written in the workspace for the iPhone adapter: continue without the
/// deep check (`DEEP_SKIP` in scripts/engines/ios_entry.py).
const DEEP_SKIP: &str = "skip-deep-check";
/// Written in the workspace with the owner's latest choice for a held copy
/// (`START_COPY` in scripts/engines/ios_entry.py).
const START_FILE: &str = "start-copy";
/// Keep the existing Unix evidence ceiling for legitimate large reports, but
/// enforce it from observed local bytes on every platform.
const ANDROID_BUGREPORT_BYTES: u64 = 256 * 1024 * 1024 * 1024;
const MIN_DISK_RESERVE: u64 = 512 * 1024 * 1024;
const MAX_DISK_RESERVE: u64 = 2 * 1024 * 1024 * 1024;

/// A device transfer is admitted only while its actual local regular file is
/// within its byte budget and the workspace filesystem retains its reserve.
struct TransferGuard {
    path: PathBuf,
    max_bytes: u64,
    reserve: u64,
}
impl TransferGuard {
    fn new(path: &Path, max_bytes: u64) -> Result<Self, String> {
        let parent = path.parent().ok_or("workspace_failed")?;
        let available = fs2::available_space(parent).map_err(|_| "workspace_failed")?;
        let reserve = (available / 20).clamp(MIN_DISK_RESERVE, MAX_DISK_RESERVE);
        if available <= reserve {
            return Err("insufficient_disk_space".into());
        }
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err("workspace_failed".into()),
        }
        Ok(Self {
            path: path.to_path_buf(),
            max_bytes,
            reserve,
        })
    }

    /// `None` is valid while ADB has not created the destination yet.
    fn check(&self) -> Result<Option<u64>, String> {
        let size = match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_file() => Some(meta.len()),
            Ok(_) => return Err("acquisition_failed".into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err("workspace_failed".into()),
        };
        if size.is_some_and(|size| size > self.max_bytes) {
            return Err("acquisition_failed".into());
        }
        let parent = self.path.parent().ok_or("workspace_failed")?;
        if fs2::available_space(parent).map_err(|_| "workspace_failed")? <= self.reserve {
            return Err("insufficient_disk_space".into());
        }
        Ok(size)
    }

    fn finish(&self) -> Result<u64, String> {
        self.check()?.ok_or_else(|| "acquisition_failed".into())
    }
}

fn remove_partial_transfer(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("workspace_failed".into()),
    }
}
// The device, its workspace and the session's controls; grouping them
// would only move the same list into a struct used once.
#[allow(clippy::too_many_arguments)]
pub fn acquire(
    catalog: &Catalog,
    platform: &str,
    id: &str,
    work: &Path,
    cancel: &AtomicBool,
    adb_session: Option<&adb::Session>,
    options: &Options,
    on_progress: &dyn Fn(&Progress),
    on_diagnostic: &dyn Fn(&str),
) -> Result<PathBuf, String> {
    let (password_supplied, capture_network) = (options.password_supplied, options.capture_network);
    if !valid_id(id) {
        return Err("invalid_device".into());
    }
    if !devices(catalog, platform, work, cancel, adb_session)?
        .iter()
        .any(|d| d.id == id && (d.authorized || (platform == "ios" && d.needs_trust)))
    {
        return Err("device_not_authorized".into());
    }
    let (tool, args, target) = if platform == "android" {
        let evidence = work.join("acquired");
        std::fs::create_dir(&evidence).map_err(|_| "workspace_failed")?;
        let path = evidence.join("bugreport.zip");
        (
            "adb",
            vec![
                "-s".into(),
                id.into(),
                "bugreport".into(),
                path.to_string_lossy().into_owned(),
            ],
            path,
        )
    } else if catalog.available("ios-usb") {
        (
            "ios-usb",
            vec![
                "backup".into(),
                id.into(),
                if password_supplied {
                    "encrypted".into()
                } else {
                    "plain".into()
                },
                if capture_network {
                    "network".into()
                } else {
                    "no-network".into()
                },
                if options.start.is_some() {
                    "hold".into()
                } else if options.deep_check {
                    "deep".into()
                } else {
                    "no-deep".into()
                },
            ],
            work.join("ios-backup").join(id),
        )
    } else {
        let path = work.join("ios-backup");
        std::fs::create_dir(&path).map_err(|_| "workspace_failed")?;
        (
            "idevicebackup2",
            vec![
                "-u".into(),
                id.into(),
                "backup".into(),
                "--full".into(),
                path.to_string_lossy().into_owned(),
            ],
            path,
        )
    };
    let android_transfer = (platform == "android")
        .then(|| TransferGuard::new(&target, ANDROID_BUGREPORT_BYTES))
        .transpose()?;
    let out = if platform == "android" {
        let session = adb_session.ok_or("adb_session_required")?;
        // The bug report arrives as one file: how much of it has been copied
        // so far, measured on disk, is the copy's size.
        let evidence = target.parent().map(Path::to_path_buf).unwrap_or_default();
        let report = |percent: Option<f64>| {
            let copied = copied_bytes(&evidence);
            if copied > 0 || percent.is_some() {
                on_progress(&Progress {
                    phase: "acquiring".into(),
                    percent,
                    stored_bytes: copied,
                    ..Progress::default()
                });
            }
        };
        // ADB keeps its own progress line to itself unless it writes to a
        // terminal, so the phone is asked directly: `bugreportz -p` prints
        // its progress as it gathers the report, which is then pulled and
        // deleted from the phone (ADB's own bugreport leaves it there).
        let shown = std::cell::Cell::new(0.0_f64);
        let gathered = session.run_monitored(
            catalog,
            &[
                "-s".into(),
                id.into(),
                "shell".into(),
                "bugreportz".into(),
                "-p".into(),
            ],
            work,
            cancel,
            Duration::from_secs(1800),
            &|output| {
                if let Some(percent) = bugreportz_percent(output) {
                    shown.set(shown.get().max(percent));
                    report(Some(shown.get()));
                }
                Ok(())
            },
        )?;
        match bugreportz_path(&gathered.stdout) {
            Some(remote) => {
                report(Some(100.0));
                let guard = android_transfer.as_ref().ok_or("workspace_failed")?;
                let pulled = session.run_monitored(
                    catalog,
                    &[
                        "-s".into(),
                        id.into(),
                        "pull".into(),
                        remote.clone(),
                        target.to_string_lossy().into_owned(),
                    ],
                    work,
                    cancel,
                    Duration::from_secs(1800),
                    &|_| {
                        report(Some(100.0));
                        guard.check().map(|_| ())
                    },
                );
                // Also when the scan was cancelled: the phone keeps no report
                // of itself that this scan asked for.
                let _ = session.run(
                    catalog,
                    &[
                        "-s".into(),
                        id.into(),
                        "shell".into(),
                        "rm".into(),
                        "-f".into(),
                        remote,
                    ],
                    work,
                    &AtomicBool::new(false),
                    Duration::from_secs(10),
                );
                match pulled {
                    Ok(output) => output,
                    Err(error) => {
                        remove_partial_transfer(&target)?;
                        return Err(error);
                    }
                }
            }
            // Android before 7 has no bugreportz: ADB's own bug report, with
            // the size copied as its only progress.
            None => {
                let guard = android_transfer.as_ref().ok_or("workspace_failed")?;
                match session.run_monitored(
                    catalog,
                    &args,
                    work,
                    cancel,
                    Duration::from_secs(1800),
                    &|output| {
                        report(adb_percent(output));
                        guard.check().map(|_| ())
                    },
                ) {
                    Ok(output) => output,
                    Err(error) => {
                        remove_partial_transfer(&target)?;
                        return Err(error);
                    }
                }
            }
        }
    } else {
        let (program, _) = catalog.resolve(tool)?;
        // The choice last handed to the adapter; it starts at "hold".
        let written = AtomicU8::new(u8::MAX);
        process::run_monitored(
            &program,
            &args,
            work,
            cancel,
            // A full 2 TB iPhone takes about two days over USB.
            Duration::from_secs(72 * 60 * 60),
            &|_| {
                if let Some(progress) = acquisition_progress(work) {
                    on_progress(&progress);
                }
                if options
                    .skip_deep_check
                    .is_some_and(|skip| skip.load(std::sync::atomic::Ordering::SeqCst))
                    && !work.join(DEEP_SKIP).exists()
                {
                    let _ = fresh_file::write(work, DEEP_SKIP, b"skip");
                }
                if let Some(start) = options.start {
                    let choice = start.load(std::sync::atomic::Ordering::SeqCst);
                    if choice != written.load(std::sync::atomic::Ordering::SeqCst) {
                        // Written whole, then renamed over the previous one,
                        // so the adapter never reads a half-written choice.
                        // A failed rename (the file briefly open on Windows)
                        // is tried again on the next tick.
                        let partial = "start-copy.partial";
                        if fresh_file::write(work, partial, start_word(choice)).is_ok()
                            && std::fs::rename(work.join(partial), work.join(START_FILE)).is_ok()
                        {
                            written.store(choice, std::sync::atomic::Ordering::SeqCst);
                        }
                    }
                }
                Ok(())
            },
            process::Policy::Iphone,
        )?
    };
    if platform == "android" {
        let guard = android_transfer.as_ref().ok_or("workspace_failed")?;
        if out.code != Some(0) {
            remove_partial_transfer(&target)?;
        } else if let Err(error) = guard.finish() {
            remove_partial_transfer(&target)?;
            return Err(error);
        }
    }
    if platform == "ios" && out.code == Some(78) {
        return Err("backup_password_required".into());
    }
    if platform == "ios" && out.code == Some(79) {
        return Err("insufficient_disk_space".into());
    }
    // Actionable phone states reported by the adapter.
    if platform == "ios" {
        let code = match out.code {
            Some(81) => Some("device_locked"),
            Some(82) => Some("device_disconnected"),
            Some(83) => Some("device_not_trusted"),
            Some(84) => Some("device_cancelled"),
            // "Don't Trust" pressed, and a passcode prompt the phone dropped
            // unanswered on every attempt (the adapter already retried).
            Some(85) => Some("device_trust_denied"),
            Some(86) => Some("device_passcode_timeout"),
            // The phone could not be asked whether the deep check started.
            Some(87) => Some("deep_check_failed"),
            _ => None,
        };
        if let Some(code) = code {
            return Err(code.into());
        }
    }
    if out.code != Some(0) || !target.exists() {
        if let Some(code) = failure_diagnostic(&out) {
            on_diagnostic(&code);
        }
        return Err("acquisition_failed".into());
    }
    if platform == "android" {
        if let Some(session) = adb_session {
            let copied = copied_bytes(&target.parent().map(Path::to_path_buf).unwrap_or_default());
            let report = |step: &str, apps: u64, connections: u64| {
                on_progress(&Progress {
                    phase: "acquiring".into(),
                    percent: Some(100.0),
                    stored_bytes: copied,
                    step: Some(step.into()),
                    apps,
                    connections,
                    ..Progress::default()
                });
            };
            report("extracted", 0, 0);
            let inventory =
                android_inventory(catalog, session, id, work, cancel, capture_network, &report);
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err("cancelled".into());
            }
            if let Ok(bytes) = serde_json::to_vec(&inventory) {
                let _ = fresh_file::write(work, ANDROID_INVENTORY, &bytes);
            }
        }
    }
    // ADB owns a temporary USB authorization; no wireless connection or reboot is requested.
    Ok(target)
}
/// Written next to the evidence, outside the parser snapshot.
pub const ANDROID_INVENTORY: &str = "android-inventory.json";
/// The inventory is assembled from bounded command output and at most 4,000
/// packages. Keep its on-disk protocol bounded while leaving ample headroom.
pub const ANDROID_INVENTORY_BYTES: u64 = 128 * 1024 * 1024;
/// What an iPhone needs installed on this computer and is missing: Apple's
/// USB service ("apple-devices", installed by Apple Devices or iTunes on
/// Windows) or usbmuxd ("usbmuxd" on Linux). None when it is there, or on
/// macOS, which always has it. Answers at once, so a search never waits for
/// a service that is not there.
pub fn apple_usb_missing() -> Option<&'static str> {
    #[cfg(windows)]
    {
        // Apple Mobile Device Service listens on this local port.
        let service = std::net::SocketAddr::from(([127, 0, 0, 1], 27015));
        let present =
            std::net::TcpStream::connect_timeout(&service, Duration::from_millis(500)).is_ok();
        (!present).then_some("apple-devices")
    }
    #[cfg(target_os = "linux")]
    {
        // usbmuxd may only run while an Apple device is plugged in: its
        // program being installed is enough.
        let present = [
            "/run/usbmuxd",
            "/var/run/usbmuxd",
            "/usr/sbin/usbmuxd",
            "/usr/bin/usbmuxd",
            "/sbin/usbmuxd",
            "/usr/local/sbin/usbmuxd",
        ]
        .iter()
        .any(|path| std::path::Path::new(path).exists());
        (!present).then_some("usbmuxd")
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

/// Crash reports and the sysdiagnose shutdown log read by the iOS adapter.
pub const IOS_DIAGNOSTICS: &str = "ios-diagnostics";
/// Read-only `adb shell` queries that need no root: installed packages and
/// their installer, APK hashes, open sockets (only when the person asked to
/// review connections) and traffic-redirect settings. Each step is best
/// effort; a refused step is recorded, never fatal.
pub fn android_inventory(
    catalog: &Catalog,
    session: &adb::Session,
    id: &str,
    work: &Path,
    cancel: &AtomicBool,
    connections: bool,
    report: &dyn Fn(&str, u64, u64),
) -> enigm_scan_core::android::Inventory {
    use enigm_scan_core::android;
    let shell = |command: &str, seconds: u64| -> Option<String> {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let args = vec!["-s".into(), id.into(), "shell".into(), command.into()];
        let out = session
            .run(catalog, &args, work, cancel, Duration::from_secs(seconds))
            .ok()?;
        (out.code == Some(0)).then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let mut inventory = android::Inventory::default();
    report("apps", 0, 0);
    match shell("pm list packages -f -i -U", 120) {
        Some(text) => {
            inventory.packages = android::parse_packages(&text);
            report("apps", inventory.packages.len() as u64, 0);
            inventory.packages_status = if inventory.packages.is_empty() {
                "failed"
            } else {
                "completed"
            }
            .into();
        }
        None => inventory.packages_status = "failed".into(),
    }
    if let Some(text) = shell("pm list packages -s", 120) {
        android::mark_system(&mut inventory.packages, &text);
    }
    read_initiators(&shell, &mut inventory.packages);
    let paths: Vec<String> = inventory
        .packages
        .iter()
        .filter(|p| android::hashable(&p.path))
        .map(|p| p.path.clone())
        .collect();
    let mut hashed = 0;
    for chunk in paths.chunks(40) {
        let chunk: Vec<&str> = chunk.iter().map(String::as_str).collect();
        let command = android::hash_command(&chunk);
        if let Some(text) = shell(&command, 300) {
            hashed += android::apply_hashes(&mut inventory.packages, &text);
        }
    }
    inventory.hashes_status = if paths.is_empty() {
        "skipped"
    } else if hashed == 0 {
        "unsupported"
    } else {
        "completed"
    }
    .into();
    inventory.certificates_status = apk_certificates(
        &|args: &[String], seconds: u64, observe| {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return None;
            }
            let mut full = vec!["-s".to_string(), id.to_string()];
            full.extend_from_slice(args);
            let result = match observe {
                Some(observe) => session.run_monitored(
                    catalog,
                    &full,
                    work,
                    cancel,
                    Duration::from_secs(seconds),
                    observe,
                ),
                None => session.run(catalog, &full, work, cancel, Duration::from_secs(seconds)),
            };
            result
                .ok()
                .filter(|out| out.code == Some(0))
                .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        },
        work,
        &mut inventory.packages,
    );
    let apps = inventory.packages.len() as u64;
    if connections {
        report("connections", apps, 0);
    }
    match connections
        .then(|| {
            shell(
                "cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null; true",
                60,
            )
        })
        .flatten()
    {
        _ if !connections => inventory.network_status = "skipped".into(),
        Some(text) if text.contains("local_address") => {
            inventory.remote_addresses = android::parse_proc_net(&text);
            inventory.network_status = "completed".into();
            report("connections", apps, inventory.remote_addresses.len() as u64);
        }
        // Android 10+ may deny /proc/net to the shell user.
        Some(_) => inventory.network_status = "unsupported".into(),
        None => inventory.network_status = "failed".into(),
    }
    // What each app sent in the background, from the phone's own network
    // usage statistics (readable without root, unlike live connections on
    // Android 10 and later).
    inventory.upload_status = if !connections {
        "skipped".into()
    } else {
        match shell("dumpsys netstats detail", 90) {
            Some(text) if text.contains("UID stats:") => {
                let sent = android::parse_background_upload(&text);
                let mut apps: Vec<(String, u64)> = inventory
                    .packages
                    .iter()
                    .filter_map(|p| Some((p.id.clone(), *sent.get(&p.uid?)?)))
                    .filter(|(_, bytes)| *bytes > 0)
                    .collect();
                apps.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                apps.truncate(200);
                inventory.background_upload = apps;
                "completed".into()
            }
            Some(_) => "unsupported".into(),
            None => "failed".into(),
        }
    };
    let setting = |name: &str| {
        shell(&format!("settings get global {name}"), 30)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && v != "null" && v.len() <= 253)
    };
    inventory.private_dns_mode = setting("private_dns_mode");
    inventory.private_dns_host = setting("private_dns_specifier");
    inventory.http_proxy = setting("http_proxy");
    behavior_inventory(&shell, &mut inventory);
    inventory
}
/// Who started each install (Android 11 and later): an app whose records
/// name a store while a computer started the install is then not taken for a
/// store app when certificates are chosen.
fn read_initiators(
    shell: &dyn Fn(&str, u64) -> Option<String>,
    packages: &mut [enigm_scan_core::android::Package],
) {
    use enigm_scan_core::behavior;
    let Some(text) = shell(behavior::INITIATORS_COMMAND, 120) else {
        return;
    };
    let initiators = behavior::parse_initiators(&text);
    for package in packages.iter_mut() {
        package.initiator = initiators.get(&package.id).cloned();
    }
}
/// At most this many APKs, and this many bytes in all, are copied for their
/// signing certificate: spyware is a small app, and the copy must stay quick.
const CERTIFICATE_APPS: usize = 60;
const CERTIFICATE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Signing certificates of the apps that did not come from a store: each APK
/// is copied over USB (`adb pull`, read-only on the phone), read, and deleted
/// at once. Store and pre-installed apps are not copied.
/// Watches a running ADB command's output; an error stops it.
type AdbObserver<'a> = &'a dyn Fn(&[u8]) -> Result<(), String>;
/// Runs an ADB command with a timeout in seconds and an optional observer.
type AdbRunner<'a> = &'a dyn Fn(&[String], u64, Option<AdbObserver<'_>>) -> Option<String>;
fn apk_certificates(
    adb: AdbRunner<'_>,
    work: &Path,
    packages: &mut [enigm_scan_core::android::Package],
) -> String {
    use enigm_scan_core::{android, apk};
    let wanted: Vec<usize> = (0..packages.len())
        .filter(|&i| android::needs_certificate(&packages[i]))
        .collect();
    if wanted.is_empty() {
        return "skipped".into();
    }
    // Sizes first, so a huge APK is never copied.
    let mut sizes = std::collections::HashMap::new();
    for chunk in wanted.chunks(40) {
        let paths: Vec<String> = chunk
            .iter()
            .map(|&i| format!("'{}'", packages[i].path))
            .collect();
        let command = format!("stat -c '%s %n' {} 2>/dev/null; true", paths.join(" "));
        let Some(text) = adb(&["shell".into(), command], 60, None) else {
            continue;
        };
        for line in text.lines() {
            if let Some((size, path)) = line.trim().split_once(' ') {
                if let Ok(size) = size.parse::<u64>() {
                    sizes.insert(path.to_string(), size);
                }
            }
        }
    }
    let folder = work.join("apk-certificates");
    // New, so that it is never a link to another folder.
    if std::fs::create_dir(&folder).is_err() {
        return "failed".into();
    }
    let (mut copied, mut read, mut skipped, mut total) = (0usize, 0usize, 0usize, 0u64);
    for &i in &wanted {
        let size = sizes.get(&packages[i].path).copied();
        let remaining = CERTIFICATE_BYTES.saturating_sub(total);
        if copied >= CERTIFICATE_APPS
            || size.is_none_or(|s| s > apk::MAX_APK_BYTES || s > remaining)
        {
            skipped += 1;
            continue;
        }
        let local = folder.join(format!("{i}.apk"));
        let Ok(transfer) = TransferGuard::new(&local, apk::MAX_APK_BYTES.min(remaining)) else {
            skipped += 1;
            continue;
        };
        let pulled = adb(
            &[
                "pull".into(),
                packages[i].path.clone(),
                local.to_string_lossy().into_owned(),
            ],
            300,
            Some(&|_| transfer.check().map(|_| ())),
        )
        .is_some();
        let actual = pulled.then(|| transfer.finish().ok()).flatten();
        let certificates = actual.and_then(|_| apk::signing_certificates(&local).ok());
        if remove_partial_transfer(&local).is_err() {
            let _ = std::fs::remove_dir_all(&folder);
            return "failed".into();
        }
        if let Some(actual) = actual {
            total += actual;
            copied += 1;
        }
        match certificates {
            Some(certs) => {
                read += 1;
                packages[i].cert_sha256 = certs.iter().map(|c| c.sha256.clone()).collect();
                packages[i].cert_sha1 = certs.into_iter().map(|c| c.sha1).collect();
            }
            None => skipped += 1,
        }
    }
    let _ = std::fs::remove_dir_all(&folder);
    match (read, skipped) {
        (0, _) => "failed",
        (_, 0) => "completed",
        _ => "partial",
    }
    .into()
}
/// Fixed shell commands for behavioural data. Built only from constants.
#[derive(Clone, Copy)]
enum BehaviorCommand {
    Settings,
    Launcher,
    Permissions,
    /// One operation per command: each answer stays within the output bound.
    AppOps(&'static str),
    Integrity,
    Processes,
    /// Signs of tampering: Play Protect, disabled apps, the temporary
    /// folder of USB debugging, the framework folders, setuid programs.
    Hardening,
    /// When each app was last on screen and last ran in the background.
    Usage,
}
impl BehaviorCommand {
    fn text(self) -> String {
        use enigm_scan_core::behavior;
        match self {
            Self::Settings => format!(
                "for k in {}; do echo \"$k=$(settings get secure $k)\"; done; true",
                [
                    "enabled_accessibility_services",
                    "enabled_notification_listeners",
                    "enabled_input_methods",
                    "default_input_method",
                    "sms_default_application",
                    "always_on_vpn_app",
                ]
                .join(" ")
            ),
            Self::Launcher => "cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER 2>/dev/null; true".into(),
            // Filtered on the phone: the full dump exceeds the bounded output.
            Self::Permissions => format!(
                "dumpsys package packages 2>/dev/null | grep -E '^  Package \\[|firstInstallTime=|^    codePath=|^    User 0: |archiveState=|permission\\.({}): granted=true'; true",
                behavior::SENSITIVE_PERMISSIONS
                    .iter()
                    .map(|(p, _)| *p)
                    .collect::<Vec<_>>()
                    .join("|")
            ),
            Self::AppOps(op) => {
                format!("echo '#op {op}'; dumpsys appops --op {op} 2>/dev/null; true")
            }
            Self::Integrity => format!(
                "getprop; echo '#selinux'; getenforce 2>/dev/null; echo '#su'; ls {} 2>/dev/null; true",
                behavior::SU_PATHS.join(" ")
            ),
            Self::Processes => enigm_scan_core::android_processes::COMMAND.into(),
            Self::Hardening => enigm_scan_core::android_integrity::COMMAND.into(),
            Self::Usage => behavior::USAGE_COMMAND.into(),
        }
    }
}
/// Read-only queries for behavioural analysis (`enigm_scan_core::behavior`):
/// special access, launcher icons, granted permissions, recent microphone and
/// camera use and system integrity. Fixed commands, no root, best effort.
fn behavior_inventory(
    shell: &dyn Fn(&str, u64) -> Option<String>,
    inventory: &mut enigm_scan_core::android::Inventory,
) {
    use enigm_scan_core::behavior;
    inventory.behavior_status = "completed".into();
    match shell(&BehaviorCommand::Settings.text(), 60) {
        Some(text) if text.contains("enabled_accessibility_services=") => {
            let settings = behavior::parse_settings(&text);
            let components = |key: &str| {
                settings
                    .get(key)
                    .map(|v| behavior::parse_components(v))
                    .unwrap_or_default()
            };
            inventory.accessibility_services = components("enabled_accessibility_services");
            inventory.notification_listeners = components("enabled_notification_listeners");
            inventory.input_methods = components("enabled_input_methods");
            inventory.default_input_method = components("default_input_method").into_iter().next();
            let package = |key: &str| {
                settings
                    .get(key)
                    .filter(|v| !v.contains(['/', ' ', ':']) && v.contains('.') && v.len() <= 255)
                    .cloned()
            };
            inventory.default_sms = package("sms_default_application");
            inventory.always_on_vpn = package("always_on_vpn_app");
            inventory.settings_status = "completed".into();
        }
        _ => inventory.settings_status = "failed".into(),
    }
    match shell("dumpsys device_policy 2>/dev/null; true", 60) {
        Some(text) if text.contains("Device Policy") => {
            inventory.device_admins = behavior::parse_device_admins(&text);
            inventory.admins_status = "completed".into();
        }
        _ => inventory.admins_status = "unsupported".into(),
    }
    match shell(behavior::ROLES_COMMAND, 60) {
        Some(text) if text.contains("roles=") => {
            inventory.roles = behavior::parse_roles(&text);
            inventory.roles_status = "completed".into();
        }
        _ => inventory.roles_status = "unsupported".into(),
    }
    inventory.launchable = shell(&BehaviorCommand::Launcher.text(), 60)
        .and_then(|text| behavior::parse_launchable(&text));
    match shell(&BehaviorCommand::Permissions.text(), 120) {
        Some(text) if text.contains("Package [") => {
            inventory.recorded = enigm_scan_core::android_integrity::parse_recorded(&text);
            let grants = behavior::parse_package_grants(&text);
            for package in inventory.packages.iter_mut() {
                if let Some((granted, installed)) = grants.get(&package.id) {
                    package.granted = granted.iter().cloned().collect();
                    package.first_install = installed.clone();
                }
            }
            inventory.permissions_status = "completed".into();
        }
        _ => inventory.permissions_status = "unsupported".into(),
    }
    // Some operations do not exist on every version of Android. Without the
    // microphone, the camera or the location the check did not see them.
    let mut answered = std::collections::HashSet::new();
    for op in behavior::WATCHED_OPS {
        if let Some(text) = shell(&BehaviorCommand::AppOps(op).text(), 60)
            .filter(|text| text.contains("Package ") || text.contains("AppOps"))
        {
            answered.insert(*op);
            inventory.app_ops.extend(behavior::parse_app_ops(&text));
        }
    }
    inventory.app_ops_status = if ["RECORD_AUDIO", "CAMERA", "FINE_LOCATION"]
        .iter()
        .all(|op| answered.contains(op))
    {
        "completed"
    } else {
        "unsupported"
    }
    .into();
    match shell(&BehaviorCommand::Integrity.text(), 60) {
        Some(text) if text.contains("#selinux") => {
            let (props, rest) = text.split_once("#selinux").unwrap_or((&text, ""));
            let (selinux, su) = rest.split_once("#su").unwrap_or((rest, ""));
            inventory.properties = behavior::parse_properties(props);
            inventory.selinux = selinux
                .trim()
                .lines()
                .next()
                .map(str::trim)
                .filter(|v| ["Enforcing", "Permissive", "Disabled"].contains(v))
                .map(str::to_owned);
            inventory.su_paths = behavior::parse_su_paths(su);
            inventory.integrity_status = if inventory.properties.is_empty() {
                "unsupported"
            } else {
                "completed"
            }
            .into();
        }
        _ => inventory.integrity_status = "failed".into(),
    }
    // Older phones (Android 7 and before) cannot choose the columns.
    let processes = shell(&BehaviorCommand::Processes.text(), 60)
        .map(|text| enigm_scan_core::android_processes::parse_processes(&text))
        .unwrap_or_default();
    inventory.processes_status = if processes.is_empty() {
        "unsupported"
    } else {
        "completed"
    }
    .into();
    inventory.processes = processes;
    use enigm_scan_core::android_integrity as integrity;
    match shell(&BehaviorCommand::Hardening.text(), 90) {
        Some(text) if text.contains("#disabled") => {
            inventory.hardening = integrity::parse_hardening(&text);
            inventory.hardening_status = "completed".into();
        }
        _ => inventory.hardening_status = "unsupported".into(),
    }
    let (now, since, usage) = shell(&BehaviorCommand::Usage.text(), 60)
        .map(|text| behavior::parse_usage(&text))
        .unwrap_or_default();
    // Without the start of the records the signal cannot be weighed: the
    // source is then reported as not read.
    inventory.usage_status = if now.is_some() && since.is_some() && !usage.is_empty() {
        "completed"
    } else {
        "unsupported"
    }
    .into();
    inventory.usage_now = now;
    inventory.usage_since = since;
    inventory.usage = usage;
    if let Some(text) = shell(behavior::ALARMS_COMMAND, 60) {
        let (uptime, wakeups) = behavior::parse_alarm_wakeups(&text);
        inventory.alarm_uptime = uptime;
        inventory.alarm_wakeups = wakeups;
    }
    // Restricted settings exist from Android 13; older phones say nothing.
    if let Some(text) = shell(
        &BehaviorCommand::AppOps(integrity::RESTRICTED_SETTINGS).text(),
        60,
    ) {
        inventory.restricted_allowed = integrity::parse_restricted_allowed(&text);
    }
}
/// A fixed, non-sensitive diagnostic for an unexplained adapter failure: the
/// resource limit or signal that ended it, or the adapter's own diagnostic
/// line (a fixed code or exception class names only). Anything else is dropped.
pub fn failure_diagnostic(out: &process::Output) -> Option<String> {
    if let Some(signal) = out.signal {
        #[cfg(unix)]
        {
            if signal == libc::SIGXCPU {
                return Some("engine_cpu_limit".into());
            }
            if signal == libc::SIGXFSZ {
                return Some("engine_file_size_limit".into());
            }
        }
        return Some(format!("engine_signal_{signal}"));
    }
    let text = std::str::from_utf8(&out.stderr).ok()?;
    let value = text
        .lines()
        .rev()
        .find_map(|line| line.trim_end().strip_prefix("diagnostic:"))?;
    valid_diagnostic(value).then(|| value.to_string())
}
/// `exc:Name>Name` (up to four Python class names) or a lowercase fixed code.
pub fn valid_diagnostic(value: &str) -> bool {
    let name = |part: &str| {
        part.len() <= 48
            && part
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    if let Some(chain) = value.strip_prefix("exc:") {
        let parts: Vec<_> = chain.split('>').collect();
        return parts.len() <= 4 && parts.iter().all(|part| name(part));
    }
    (3..=48).contains(&value.len())
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}
/// Real acquisition progress published by the adapter: the phase, the
/// completion percentage reported by the phone and observed counters.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<f64>,
    pub kept: u64,
    pub discarded: u64,
    pub received_bytes: u64,
    pub stored_bytes: u64,
    /// The phone's network is being observed alongside the copy.
    #[serde(default)]
    pub capturing: bool,
    /// The owner started a sysdiagnose on the phone during the copy:
    /// "generating", then "ready". Absent when none was started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysdiagnose: Option<String>,
    /// iPhone: locked while the deep check waits for it, so its diagnostic
    /// files cannot be listed until the person unlocks it.
    #[serde(default)]
    pub locked: bool,
    /// What the copy is doing once the data is out of the phone:
    /// "extracted", "diagnostics" (iPhone, waiting for the sysdiagnose),
    /// "apps" or "connections" (Android, read over ADB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    /// Android: installed apps whose permissions and access were read.
    #[serde(default)]
    pub apps: u64,
    /// Android: open connections read from the phone.
    #[serde(default)]
    pub connections: u64,
}
/// Steps the copy may report, in the order they happen.
const STEPS: [&str; 4] = ["extracted", "diagnostics", "apps", "connections"];
/// The phone's own progress while it gathers its bug report, from the last
/// complete `PROGRESS:<done>/<total>` line of `bugreportz -p`, below 100
/// until the report is ready.
fn bugreportz_percent(output: &[u8]) -> Option<f64> {
    let text = String::from_utf8_lossy(output);
    // The last line may still be arriving; only finished lines count.
    let done_lines = text.rsplit_once('\n').map_or("", |(lines, _)| lines);
    done_lines.lines().rev().find_map(|line| {
        let (done, total) = line.trim().strip_prefix("PROGRESS:")?.split_once('/')?;
        let (done, total): (f64, f64) = (done.parse().ok()?, total.parse().ok()?);
        (total > 0.0 && done >= 0.0).then(|| (done * 100.0 / total).min(99.0))
    })
}
/// Where `bugreportz` left the report on the phone (`OK:<path>`), only when
/// it is a plain absolute path to a ZIP file.
fn bugreportz_path(output: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(output);
    let path = text
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("OK:"))?
        .trim();
    let plain = path.starts_with('/')
        && path.ends_with(".zip")
        && path.len() <= 255
        && !path.contains("..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b));
    plain.then(|| path.to_owned())
}
/// The last percentage ADB printed while the phone gathers its bug report
/// ("[ 45%] generating bugreport-...zip"), when it prints one.
fn adb_percent(output: &[u8]) -> Option<f64> {
    let text = String::from_utf8_lossy(output);
    text.rmatch_indices("%]").find_map(|(end, _)| {
        let start = text[..end].rfind('[')?;
        let value: f64 = text[start + 1..end].trim().parse().ok()?;
        (0.0..=100.0).contains(&value).then_some(value)
    })
}
/// Bytes written so far by the files directly in `dir` (the Android bug
/// report while ADB copies it).
fn copied_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| entry.metadata().ok())
                .filter(std::fs::Metadata::is_file)
                .map(|meta| meta.len())
                .sum()
        })
        .unwrap_or(0)
}
fn acquisition_progress(work: &Path) -> Option<Progress> {
    let bytes = crate::control_file::read_bounded(work, "acquisition-status.json", 1024).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let phase = value["phase"].as_str()?;
    // Guidance phases come from the phone's own prompts (Trust, passcode).
    if ![
        "acquiring",
        "capturing",
        "awaiting_trust",
        "awaiting_passcode",
        // The phone dropped an unanswered passcode prompt; the copy restarts.
        "passcode_retry",
        // After Trust, waiting for the owner to start the deep check.
        "deep_wait",
        // Paired while searching, waiting for Start on the ready step.
        "trusted",
        // The deep check, prepared on the ready step, is confirmed.
        "deep_ready",
    ]
    .contains(&phase)
    {
        return None;
    }
    let count = |key: &str| value[key].as_u64().unwrap_or(0);
    Some(Progress {
        phase: phase.to_string(),
        percent: value["percent"]
            .as_f64()
            .filter(|p| p.is_finite() && (0.0..=100.0).contains(p)),
        kept: count("kept"),
        discarded: count("discarded"),
        received_bytes: count("receivedBytes"),
        stored_bytes: count("storedBytes"),
        capturing: value["capturing"].as_bool().unwrap_or(false),
        locked: value["locked"].as_bool().unwrap_or(false),
        sysdiagnose: value["sysdiagnose"]
            .as_str()
            .filter(|s| ["generating", "ready"].contains(s))
            .map(str::to_owned),
        step: value["step"]
            .as_str()
            .filter(|s| STEPS.contains(s))
            .map(str::to_owned),
        ..Progress::default()
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_apps_from_outside_the_stores_are_copied_and_every_copy_is_deleted() {
        use enigm_scan_core::android::Package;
        let package = |id: &str, installer: Option<&str>, system: bool| Package {
            id: id.into(),
            path: format!("/data/app/~~x==/{id}-1==/base.apk"),
            installer: installer.map(str::to_owned),
            system,
            ..Default::default()
        };
        let mut packages = vec![
            package("com.whatsapp", Some("com.android.vending"), false),
            package("com.android.settings", None, true),
            package(
                "com.example.sideloaded",
                Some("com.google.android.packageinstaller"),
                false,
            ),
            package("com.example.huge", None, false),
        ];
        let work = tempfile::tempdir().unwrap();
        let calls = std::sync::Mutex::new(Vec::<String>::new());
        let adb = |args: &[String], _: u64, observe: Option<AdbObserver<'_>>| -> Option<String> {
            calls.lock().unwrap().push(args.join(" "));
            match args[0].as_str() {
                "shell" => Some(
                    "1200 /data/app/~~x==/com.example.sideloaded-1==/base.apk\n\
                     900000000 /data/app/~~x==/com.example.huge-1==/base.apk\n"
                        .into(),
                ),
                // Not an APK: the reader refuses it, and the copy is deleted.
                "pull" => {
                    std::fs::write(&args[2], b"not a zip").ok()?;
                    let observe = observe?;
                    observe(&[]).ok()?;
                    Some(String::new())
                }
                _ => None,
            }
        };
        let status = apk_certificates(&adb, work.path(), &mut packages);
        assert_eq!(status, "failed");
        let calls = calls.lock().unwrap().clone();
        let pulls: Vec<_> = calls.iter().filter(|c| c.starts_with("pull")).collect();
        assert_eq!(pulls.len(), 1, "{calls:?}");
        assert!(pulls[0].contains("com.example.sideloaded"));
        assert!(!calls
            .iter()
            .any(|c| c.contains("com.whatsapp") || c.contains("com.android.settings")));
        assert!(!work.path().join("apk-certificates").exists());
        assert!(packages.iter().all(|p| p.cert_sha256.is_empty()));
        // Nothing outside the stores: nothing is read at all.
        let mut stores = vec![package("com.whatsapp", Some("com.android.vending"), false)];
        assert_eq!(apk_certificates(&adb, work.path(), &mut stores), "skipped");
    }
    #[test]
    fn follows_the_phone_while_it_gathers_its_bug_report() {
        let out = b"BEGIN:/data/user_de/0/com.android.shell/files/bugreports/b.zip\nPROGRESS:120/400\nPROGRESS:200/400\n";
        assert_eq!(bugreportz_percent(out), Some(50.0));
        // A line still arriving is not read.
        assert_eq!(
            bugreportz_percent(b"PROGRESS:200/400\nPROGRESS:399/4"),
            Some(50.0)
        );
        // Never 100 before the report is ready, never anything invented.
        assert_eq!(bugreportz_percent(b"PROGRESS:500/400\n"), Some(99.0));
        assert_eq!(bugreportz_percent(b"PROGRESS:5/0\n"), None);
        assert_eq!(bugreportz_percent(b"nothing\n"), None);
        assert_eq!(
            bugreportz_path(b"PROGRESS:400/400\nOK:/data/user_de/0/com.android.shell/files/bugreports/bugreport-x_2026-11-27-18-16-02.zip\n")
                .as_deref(),
            Some("/data/user_de/0/com.android.shell/files/bugreports/bugreport-x_2026-11-27-18-16-02.zip")
        );
        // Only a plain path to a ZIP file: never a failure or anything a
        // shell would read differently.
        assert_eq!(bugreportz_path(b"FAIL:could not take it\n"), None);
        assert_eq!(bugreportz_path(b"OK:/data/x.zip; rm -rf /\n"), None);
        assert_eq!(bugreportz_path(b"OK:/data/../x.zip\n"), None);
        assert_eq!(bugreportz_path(b"OK:relative.zip\n"), None);
    }
    #[test]
    fn reads_the_percentage_adb_prints_while_the_phone_gathers_its_data() {
        assert_eq!(adb_percent(b"[  5%] generating bugreport-x.zip"), Some(5.0));
        // The latest one counts; ADB rewrites the line as it goes.
        assert_eq!(
            adb_percent(b"[  5%] generating\r[ 45%] generating\r[ 46%] gen"),
            Some(46.0)
        );
        assert_eq!(adb_percent(b"[100%] /tmp/x/bugreport.zip"), Some(100.0));
        // Nothing that is not a percentage in brackets, and never above 100.
        assert_eq!(adb_percent(b"no progress here"), None);
        assert_eq!(adb_percent(b"[140%] odd"), None);
        assert_eq!(adb_percent(b"[ab%] odd"), None);
    }
    #[test]
    fn the_android_copy_is_measured_by_the_bytes_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(copied_bytes(dir.path()), 0);
        std::fs::write(dir.path().join("bugreport.zip"), vec![0u8; 4096]).unwrap();
        std::fs::create_dir(dir.path().join("inner")).unwrap();
        assert_eq!(copied_bytes(dir.path()), 4096);
        assert_eq!(copied_bytes(&dir.path().join("missing")), 0);
    }
    #[test]
    fn each_start_choice_has_the_word_the_ios_adapter_reads() {
        assert_eq!(start_word(START_HOLD), b"hold");
        assert_eq!(start_word(START_DEEP), b"deep");
        assert_eq!(start_word(START_COPY), b"no-network");
        assert_eq!(start_word(START_COPY_WITH_NETWORK), b"network");
        assert_eq!(start_word(u8::MAX), b"hold");
    }
    #[test]
    fn progress_reports_only_known_sysdiagnose_states() {
        let work = tempfile::tempdir().unwrap();
        let status = |value: serde_json::Value| {
            std::fs::write(
                work.path().join("acquisition-status.json"),
                value.to_string(),
            )
            .unwrap();
            acquisition_progress(work.path()).unwrap().sysdiagnose
        };
        assert_eq!(status(serde_json::json!({"phase": "acquiring"})), None);
        assert_eq!(
            status(serde_json::json!({"phase": "acquiring", "sysdiagnose": "generating"}))
                .as_deref(),
            Some("generating")
        );
        assert_eq!(
            status(serde_json::json!({"phase": "acquiring", "sysdiagnose": "<script>"})),
            None
        );
    }
    #[test]
    fn progress_accepts_only_real_adapter_phases_with_bounded_input() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().join("acquisition-status.json");
        assert!(acquisition_progress(work.path()).is_none());
        std::fs::write(&path, r#"{"phase":"capturing"}"#).unwrap();
        assert_eq!(
            acquisition_progress(work.path())
                .map(|p| p.phase)
                .as_deref(),
            Some("capturing")
        );
        std::fs::write(&path, r#"{"phase":"awaiting_passcode"}"#).unwrap();
        assert_eq!(
            acquisition_progress(work.path())
                .map(|p| p.phase)
                .as_deref(),
            Some("awaiting_passcode")
        );
        std::fs::write(&path, r#"{"phase":"passcode_retry"}"#).unwrap();
        assert_eq!(
            acquisition_progress(work.path())
                .map(|p| p.phase)
                .as_deref(),
            Some("passcode_retry")
        );
        std::fs::write(&path, r#"{"phase":"deep_wait","sysdiagnose":"generating"}"#).unwrap();
        let deep = acquisition_progress(work.path()).unwrap();
        assert_eq!(deep.phase, "deep_wait");
        assert_eq!(deep.sysdiagnose.as_deref(), Some("generating"));
        assert!(!deep.locked);
        // Locked while the deep check waits; only a boolean counts.
        std::fs::write(&path, r#"{"phase":"deep_wait","locked":true}"#).unwrap();
        assert!(acquisition_progress(work.path()).unwrap().locked);
        std::fs::write(&path, r#"{"phase":"deep_wait","locked":"yes"}"#).unwrap();
        assert!(!acquisition_progress(work.path()).unwrap().locked);
        // Paired while searching, waiting for Start.
        std::fs::write(&path, r#"{"phase":"trusted"}"#).unwrap();
        assert_eq!(
            acquisition_progress(work.path())
                .map(|p| p.phase)
                .as_deref(),
            Some("trusted")
        );
        // Prepared in advance and confirmed, waiting for Start.
        std::fs::write(
            &path,
            r#"{"phase":"deep_ready","sysdiagnose":"generating"}"#,
        )
        .unwrap();
        assert_eq!(
            acquisition_progress(work.path())
                .map(|p| p.phase)
                .as_deref(),
            Some("deep_ready")
        );
        for invalid in [r#"{"phase":"completed"}"#, r#"{"phase":"network""#] {
            std::fs::write(&path, invalid).unwrap();
            assert!(acquisition_progress(work.path()).is_none());
        }
        std::fs::write(
            &path,
            r#"{"phase":"acquiring","percent":42.5,"kept":10,"discarded":3,"receivedBytes":900,"storedBytes":400}"#,
        )
        .unwrap();
        assert_eq!(
            acquisition_progress(work.path()),
            Some(Progress {
                phase: "acquiring".into(),
                percent: Some(42.5),
                kept: 10,
                discarded: 3,
                received_bytes: 900,
                stored_bytes: 400,
                capturing: false,
                sysdiagnose: None,
                ..Progress::default()
            })
        );
        // The adapter says when the data is out of the phone; unknown steps
        // are dropped.
        std::fs::write(&path, r#"{"phase":"acquiring","step":"extracted"}"#).unwrap();
        assert_eq!(
            acquisition_progress(work.path()).unwrap().step.as_deref(),
            Some("extracted")
        );
        std::fs::write(&path, r#"{"phase":"acquiring","step":"anything"}"#).unwrap();
        assert_eq!(acquisition_progress(work.path()).unwrap().step, None);
        std::fs::write(&path, r#"{"phase":"awaiting_passcode","capturing":true}"#).unwrap();
        assert!(acquisition_progress(work.path()).unwrap().capturing);
        std::fs::write(&path, r#"{"phase":"acquiring","capturing":"yes"}"#).unwrap();
        assert!(!acquisition_progress(work.path()).unwrap().capturing);
        // Out-of-range or negative figures are dropped, never passed through.
        std::fs::write(&path, r#"{"phase":"acquiring","percent":140,"kept":-1}"#).unwrap();
        let p = acquisition_progress(work.path()).unwrap();
        assert_eq!((p.percent, p.kept), (None, 0));
        std::fs::write(path, vec![b' '; 1025]).unwrap();
        assert!(acquisition_progress(work.path()).is_none());
    }
    #[cfg(unix)]
    #[test]
    fn iphone_discovery_allows_cold_start_beyond_old_twenty_second_limit() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        let work = tempfile::tempdir().unwrap();
        let script = b"#!/bin/sh\nsleep 21\nprintf '[]'\n";
        let executable = work.path().join("ios-fixture");
        std::fs::write(&executable, script).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
        let manifest = serde_json::json!([{"id":"ios-usb","file":"ios-fixture","version":"fixture","sha256":enigm_scan_core::hex(&Sha256::digest(script))}]);
        let catalog = Catalog::new(
            work.path().to_path_buf(),
            &serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let result = devices(&catalog, "ios", work.path(), &AtomicBool::new(false), None).unwrap();
        assert!(result.is_empty());
    }
    #[test]
    fn diagnostics_expose_only_fixed_codes_and_exception_class_names() {
        let out = |stderr: &str, signal: Option<i32>| process::Output {
            code: if signal.is_some() { None } else { Some(1) },
            signal,
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        };
        assert_eq!(
            failure_diagnostic(&out(
                "ios_transport_failed\ndiagnostic:exc:RuntimeError>OSError\n",
                None
            ))
            .as_deref(),
            Some("exc:RuntimeError>OSError")
        );
        assert_eq!(
            failure_diagnostic(&out("diagnostic:acquisition_incomplete", None)).as_deref(),
            Some("acquisition_incomplete")
        );
        for unsafe_line in [
            "diagnostic:exc:OSError: [Errno 28] /private/var/secret",
            "diagnostic:exc:A>B>C>D>E",
            "diagnostic:Device of Someone",
            "diagnostic:exc:",
            "Traceback (most recent call last): secret",
        ] {
            assert_eq!(
                failure_diagnostic(&out(unsafe_line, None)),
                None,
                "{unsafe_line}"
            );
        }
        #[cfg(unix)]
        {
            assert_eq!(
                failure_diagnostic(&out("", Some(libc::SIGXCPU))).as_deref(),
                Some("engine_cpu_limit")
            );
            assert_eq!(
                failure_diagnostic(&out("", Some(libc::SIGXFSZ))).as_deref(),
                Some("engine_file_size_limit")
            );
            assert_eq!(
                failure_diagnostic(&out("", Some(libc::SIGKILL))).as_deref(),
                Some("engine_signal_9")
            );
        }
    }
    #[test]
    fn iphone_listing_keeps_a_bounded_usb_speed() {
        let parsed: Vec<Device> = serde_json::from_str(
            r#"[{"id":"device-1","platform":"ios","authorized":true,"usbSpeed":480000000}]"#,
        )
        .unwrap();
        assert_eq!(parsed[0].usb_speed, Some(480_000_000));
        assert!(serde_json::to_string(&parsed[0])
            .unwrap()
            .contains("\"usbSpeed\":480000000"));
        let legacy: Vec<Device> =
            serde_json::from_str(r#"[{"id":"device-1","platform":"ios","authorized":true}]"#)
                .unwrap();
        assert_eq!(legacy[0].usb_speed, None);
        assert!(!serde_json::to_string(&legacy[0])
            .unwrap()
            .contains("usbSpeed"));
    }
    #[test]
    fn preserves_authorization_state() {
        let d=parse_devices("android","List of devices attached\nSERIAL1 device product:test\nSERIAL2 unauthorized\nSERIAL3 offline\n");
        assert_eq!(d.len(), 3);
        assert!(d[0].authorized);
        assert!(!d[1].authorized);
        assert!(!d[2].authorized)
    }
    #[test]
    fn keeps_phones_that_are_still_negotiating_or_lack_permission() {
        let d = parse_devices(
            "android",
            "List of devices attached\nA1 authorizing usb:1-2 transport_id:1\nA2 connecting usb:1-3\nA3        no permissions (missing udev rules? user is in the plugdev group); see [http://developer.android.com/tools/device.html] usb:1-2 transport_id:1\n",
        );
        assert_eq!(d.len(), 3);
        assert!(d.iter().all(|d| !d.authorized));
        assert_eq!(d[0].issue, None);
        assert_eq!(d[2].issue.as_deref(), Some("usb_permission"));
    }
    #[test]
    fn a_phone_windows_cannot_hold_exclusively_is_named_as_such() {
        // As the app's own USB session lists it on Windows.
        let d = parse_devices(
            "android",
            "List of devices attached\nusb-0123456789abcdef no exclusive access\nusb-1123456789abcdef device product:a model:b device:c\n",
        );
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].issue.as_deref(), Some("usb_not_exclusive"));
        assert!(!d[0].authorized);
        assert!(d[1].authorized);
    }
    #[test]
    #[cfg(unix)]
    fn behavior_commands_run_in_a_posix_shell_with_phone_tools() {
        // Stand-ins for the phone's `settings`, `dumpsys`, `cmd`, `getprop`
        // and `getenforce`, so the exact command text is executed.
        let bin = tempfile::tempdir().unwrap();
        let tool = |name: &str, body: &str| {
            let path = bin.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        tool(
            "settings",
            r#"[ "$3" = enabled_accessibility_services ] && echo com.evil.spy/.Acc || echo null"#,
        );
        tool(
            "dumpsys",
            r#"case "$1" in
package) printf '  Package [com.evil.spy] (1):\n    firstInstallTime=2026-11-20 09:13:44\n      android.permission.RECORD_AUDIO: granted=true\n      android.permission.INTERNET: granted=true\n      android.permission.CAMERA\n' ;;
appops) printf '  Uid 1:\n    Package com.evil.spy:\n      %s (allow):\n          Access: [bg-s] 2026-11-24 21:00:00.000 (-1h) duration=+1s\n' "$3" ;;
esac"#,
        );
        tool(
            "cmd",
            "printf '1 activities found:\\n    com.whatsapp/.Main\\n'",
        );
        tool(
            "getprop",
            "printf '[ro.debuggable]: [0]\\n[ro.build.tags]: [release-keys]\\n'",
        );
        tool("getenforce", "echo Enforcing");
        tool(
            "ps",
            "[ \"$*\" = '-A -o LABEL,USER,PID,PPID,NAME' ] && printf 'LABEL USER PID PPID NAME\\nu:r:init:s0 root 1 0 init\\n'",
        );
        let run = |command: BehaviorCommand| {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(command.text())
                .env("PATH", format!("{}:/usr/bin:/bin", bin.path().display()))
                .output()
                .unwrap();
            assert!(out.status.success());
            String::from_utf8(out.stdout).unwrap()
        };
        use enigm_scan_core::behavior;
        let settings = behavior::parse_settings(&run(BehaviorCommand::Settings));
        assert_eq!(
            settings["enabled_accessibility_services"],
            "com.evil.spy/.Acc"
        );
        assert_eq!(settings.len(), 1);
        let grants = behavior::parse_package_grants(&run(BehaviorCommand::Permissions));
        assert_eq!(
            grants["com.evil.spy"].0.iter().collect::<Vec<_>>(),
            vec!["RECORD_AUDIO"]
        );
        let ops: Vec<_> = behavior::WATCHED_OPS
            .iter()
            .flat_map(|op| behavior::parse_app_ops(&run(BehaviorCommand::AppOps(op))))
            .collect();
        assert_eq!(ops.len(), behavior::WATCHED_OPS.len());
        assert!(ops
            .iter()
            .all(|o| o.state.as_deref() == Some("bg") && o.seconds_ago == 3600));
        assert_eq!(
            behavior::parse_launchable(&run(BehaviorCommand::Launcher)),
            Some(vec!["com.whatsapp".to_string()])
        );
        assert_eq!(
            enigm_scan_core::android_processes::parse_processes(&run(BehaviorCommand::Processes))
                [0]
            .name,
            "init"
        );
        let hardening = run(BehaviorCommand::Hardening);
        assert!(hardening.contains("#disabled\n") && hardening.contains("#setuid\n"));
        let _ = enigm_scan_core::android_integrity::parse_hardening(&hardening);
        let integrity = run(BehaviorCommand::Integrity);
        assert!(integrity.contains("#selinux\nEnforcing\n#su\n"));
        assert_eq!(behavior::parse_properties(&integrity).len(), 2);
    }
    #[test]
    fn an_app_claiming_a_store_over_usb_has_its_certificate_read() {
        use enigm_scan_core::android::{needs_certificate, Package};
        let app = |id: &str| Package {
            id: id.into(),
            path: format!("/data/app/~~x==/{id}-1==/base.apk"),
            installer: Some("com.android.vending".into()),
            ..Default::default()
        };
        let mut packages = vec![app("com.claims.store"), app("com.whatsapp")];
        assert!(packages.iter().all(|p| !needs_certificate(p)));
        let shell = |command: &str, _: u64| {
            assert_eq!(command, enigm_scan_core::behavior::INITIATORS_COMMAND);
            Some("  Package [com.claims.store] (1):\n    initiatingPackageName=com.android.shell\n  Package [com.whatsapp] (2):\n    initiatingPackageName=com.android.vending\n".to_string())
        };
        read_initiators(&shell, &mut packages);
        assert!(needs_certificate(&packages[0]));
        assert!(!needs_certificate(&packages[1]));
    }

    #[test]
    fn rejects_argument_injection_serials() {
        assert!(!valid_id("-s evil device"));
        assert!(!valid_id("$(touch secret)"));
        assert!(valid_id("00008110-00112233"))
    }
}
