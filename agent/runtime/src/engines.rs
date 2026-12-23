use crate::{control_file, process};
use enigm_scan_core::android::Inventory;
use enigm_scan_core::{
    fresh_file,
    model::{bounded, Engine, Finding, Report},
    rules::{Kind, VerifiedRules},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
};
/// Only evidence inside the private session workspace may be supplied here.
/// Decrypted files remain inside the session and are sanitized before parsing.
/// Starts every engine once, confined by its own policy, with a command that
/// reads nothing from a phone. Run by the portable package's self-check on
/// each platform, it proves that confinement lets the engines work there.
pub fn confined_self_check(catalog: &Catalog) -> Result<Vec<String>, String> {
    use crate::confine::Policy;
    // Every platform the app ships for can confine engines: a build where
    // confinement silently fell away must fail here, not pass unconfined.
    let support = crate::confine::support();
    if !support.files || !support.network {
        return Err(format!("engines cannot be confined here: {support:?}"));
    }
    let work = tempfile::Builder::new()
        .prefix("enigm-self-check-")
        .tempdir()
        .map_err(|_| "workspace_failed")?;
    let cancel = AtomicBool::new(false);
    let failed = |id: &str, out: &process::Output| {
        // Engines print versions and errors here, never phone data.
        let tail: String = String::from_utf8_lossy(&out.stderr)
            .chars()
            .rev()
            .take(1500)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{id}: exit {:?}, signal {:?}\n{tail}", out.code, out.signal)
    };
    let mut started = Vec::new();
    let mut runs: Vec<(&str, Vec<String>, Policy)> = vec![
        (
            "mvt-ios",
            vec!["ios".into(), "version".into()],
            Policy::Parser,
        ),
        (
            "mvt-android",
            vec!["android".into(), "version".into()],
            Policy::Parser,
        ),
        ("ios-usb", vec!["self-check".into()], Policy::Iphone),
    ];
    // Apple's multiplexer runs on every Mac: listing (no iPhone) reaches it.
    if cfg!(target_os = "macos") {
        runs.push(("ios-usb", vec!["list".into()], Policy::Iphone));
    }
    for (id, args, policy) in runs {
        let (program, _) = catalog.resolve(id)?;
        let out = process::run(
            &program,
            &args,
            work.path(),
            &cancel,
            Duration::from_secs(300),
            policy,
        )?;
        if out.code != Some(0) {
            return Err(failed(id, &out));
        }
        started.push(format!("{id} {}", args.join(" ")));
    }
    // adb: its private server under its policy, and a command sent to it.
    let session = crate::adb::Session::start(catalog)?;
    let out = session.run(
        catalog,
        &["devices".into()],
        work.path(),
        &cancel,
        Duration::from_secs(60),
    );
    session.shutdown();
    let out = out?;
    if out.code != Some(0) {
        return Err(failed("adb", &out));
    }
    started.push(
        if cfg!(windows) {
            "android usb devices"
        } else {
            "adb server, adb devices"
        }
        .into(),
    );
    Ok(started)
}

/// Room left on the disk while an encrypted copy is opened.
const MIN_FREE_ROOM: u64 = 512 * 1024 * 1024;
pub fn decrypt_ios_backup(
    catalog: &Catalog,
    source: &Path,
    destination: &Path,
    work: &Path,
    cancel: &AtomicBool,
    password: &str,
) -> Result<(), String> {
    if password.is_empty() || password.len() > 4096 || !source.is_dir() {
        return Err("backup_password_invalid".into());
    }
    // The opened copy takes about as much room as the encrypted one.
    let size: u64 = walkdir::WalkDir::new(source)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.metadata().ok())
        .filter(|meta| meta.is_file())
        .map(|meta| meta.len())
        .sum();
    let short_of_room =
        |needed: u64| fs2::available_space(work).is_ok_and(|free| free < needed + MIN_FREE_ROOM);
    if short_of_room(size) {
        return Err("insufficient_disk_space".into());
    }
    let (program, _) = catalog.resolve("mvt-ios")?;
    let result = process::run_with_input(
        &program,
        &[
            "ios-decrypt".into(),
            source.to_string_lossy().into_owned(),
            destination.to_string_lossy().into_owned(),
        ],
        work,
        cancel,
        // Decryption rewrites every file of the backup; a 2 TB phone needs hours.
        Duration::from_secs(24 * 3600),
        password.as_bytes(),
        process::Policy::Parser,
    )?;
    if result.code != Some(0) || !destination.join("Manifest.db").is_file() {
        // Not the password: something else filled the disk meanwhile.
        if short_of_room(0) {
            return Err("insufficient_disk_space".into());
        }
        return Err("backup_decryption_failed".into());
    }
    Ok(())
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineSpec {
    pub id: String,
    pub file: String,
    pub sha256: String,
    pub version: String,
    #[serde(default)]
    pub support: Vec<SupportFile>,
    /// A folder engine (PyInstaller one-dir): `file` is its executable inside
    /// `tree`, and `tree_sha256` covers every file and link in the folder.
    #[serde(default)]
    pub tree: Option<String>,
    #[serde(default)]
    pub tree_sha256: Option<String>,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportFile {
    pub file: String,
    pub sha256: String,
}
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 120
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-+".contains(&c))
}
/// A single-file engine names a file in the catalog root. A folder engine
/// names its executable as `<tree>/<path inside it>`.
fn valid_engine_path(spec: &EngineSpec) -> bool {
    match (&spec.tree, &spec.tree_sha256) {
        (None, None) => {
            plain_name(&spec.file)
                && spec
                    .file
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        }
        (Some(tree), Some(sha)) => {
            plain_name(tree)
                && sha.len() == 64
                && sha.bytes().all(|b| b.is_ascii_hexdigit())
                && spec.file.len() <= 240
                && spec
                    .file
                    .strip_prefix(&format!("{tree}/"))
                    .is_some_and(|rest| rest.split('/').all(plain_name))
        }
        _ => false,
    }
}
/// Limits for a folder engine: generous for PyInstaller one-dir output (a few
/// hundred files), small enough that a hostile folder cannot exhaust memory.
const TREE_MAX_ENTRIES: usize = 20_000;
const TREE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const TREE_MAX_DEPTH: usize = 24;
/// Digest of a folder: one line per regular file ("F", path, SHA-256) and per
/// relative link that stays inside it ("L", path, target), sorted by path and
/// joined with newlines. Anything else fails. Paths use "/" on every system.
/// `scripts/engines/engine_tree.py` computes the same value at build time.
pub fn tree_digest(dir: &Path) -> Result<String, String> {
    let bad = || "engine_integrity_failed".to_string();
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut total = 0u64;
    let mut pending = vec![(dir.to_path_buf(), String::new(), 0usize)];
    while let Some((path, rel, depth)) = pending.pop() {
        if depth > TREE_MAX_DEPTH {
            return Err(bad());
        }
        let entries = std::fs::read_dir(&path).map_err(|_| "engine_not_installed")?;
        for entry in entries {
            let entry = entry.map_err(|_| bad())?;
            let name = entry.file_name().into_string().map_err(|_| bad())?;
            if name.is_empty() || name.contains('/') || name.contains('\\') {
                return Err(bad());
            }
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if lines.len() >= TREE_MAX_ENTRIES || child_rel.len() > 400 {
                return Err(bad());
            }
            let child = entry.path();
            let meta = std::fs::symlink_metadata(&child).map_err(|_| bad())?;
            let kind = meta.file_type();
            if kind.is_symlink() {
                let target = std::fs::read_link(&child).map_err(|_| bad())?;
                let target = target.to_str().ok_or_else(bad)?.replace('\\', "/");
                // Resolve lexically against the link's folder; it must stay inside.
                let mut parts: Vec<&str> = rel.split('/').filter(|p| !p.is_empty()).collect();
                if target.starts_with('/') || target.is_empty() {
                    return Err(bad());
                }
                for part in target.split('/') {
                    match part {
                        "" | "." => {}
                        ".." => {
                            parts.pop().ok_or_else(bad)?;
                        }
                        other => parts.push(other),
                    }
                }
                lines.push((child_rel.clone(), format!("L\t{child_rel}\t{target}")));
            } else if kind.is_dir() {
                pending.push((child, child_rel, depth + 1));
            } else if kind.is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if meta.permissions().mode() & 0o022 != 0 {
                        return Err("engine_permissions_invalid".into());
                    }
                }
                total = total.saturating_add(meta.len());
                if total > TREE_MAX_BYTES {
                    return Err(bad());
                }
                let mut file = std::fs::File::open(&child).map_err(|_| "engine_unreadable")?;
                let mut hash = Sha256::new();
                let mut chunk = [0u8; 65536];
                loop {
                    let n = file.read(&mut chunk).map_err(|_| "engine_unreadable")?;
                    if n == 0 {
                        break;
                    }
                    hash.update(&chunk[..n]);
                }
                lines.push((
                    child_rel.clone(),
                    format!("F\t{child_rel}\t{}", enigm_scan_core::hex(&hash.finalize())),
                ));
            } else {
                return Err(bad());
            }
        }
    }
    lines.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let joined = lines
        .into_iter()
        .map(|(_, line)| line)
        .collect::<Vec<_>>()
        .join("\n");
    Ok(enigm_scan_core::hex(&Sha256::digest(joined.as_bytes())))
}
pub struct Catalog {
    root: PathBuf,
    specs: Vec<EngineSpec>,
    /// Whether each engine passed its check, for saying what the app can do.
    /// Running an engine always checks it again (`resolve`).
    checked: std::sync::Mutex<std::collections::HashMap<String, bool>>,
}
impl Catalog {
    pub fn new(root: PathBuf, manifest: &[u8]) -> Result<Self, String> {
        if manifest.len() > 65536 {
            return Err("engine_manifest_invalid".into());
        }
        let specs: Vec<EngineSpec> =
            serde_json::from_slice(manifest).map_err(|_| "engine_manifest_invalid")?;
        let mut ids = HashSet::new();
        for s in &specs {
            if ![
                "mvt-ios",
                "ios-usb",
                "mvt-android",
                "adb",
                "idevice_id",
                "idevicebackup2",
                "androidqf",
                "rvictl",
                "tcpdump",
                "yara-x",
            ]
            .contains(&s.id.as_str())
                || !ids.insert(&s.id)
                || !valid_engine_path(s)
                || s.sha256.len() != 64
                || !s.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                || s.version.is_empty()
            {
                return Err("engine_manifest_invalid".into());
            }
        }
        for spec in &specs {
            if spec.support.len() > 32 {
                return Err("engine_manifest_invalid".into());
            }
            for support in &spec.support {
                if support.file.is_empty()
                    || support.file.len() > 180
                    || !support.file.split('/').all(|part| {
                        !part.is_empty()
                            && part != "."
                            && part != ".."
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
                    })
                    || support.sha256.len() != 64
                    || !support.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("engine_manifest_invalid".into());
                }
            }
        }
        Ok(Self {
            root,
            specs,
            checked: Default::default(),
        })
    }
    pub fn resolve(&self, id: &str) -> Result<(PathBuf, String), String> {
        let spec = self
            .specs
            .iter()
            .find(|s| s.id == id)
            .ok_or("engine_not_installed")?;
        let path = self.root.join(&spec.file);
        self.verify_file(&path, &spec.sha256)?;
        if let (Some(tree), Some(expected)) = (&spec.tree, &spec.tree_sha256) {
            let folder = self.root.join(tree);
            let canonical_root = self
                .root
                .canonicalize()
                .map_err(|_| "engine_not_installed")?;
            let canonical = folder.canonicalize().map_err(|_| "engine_not_installed")?;
            let meta = std::fs::symlink_metadata(&folder).map_err(|_| "engine_not_installed")?;
            if !meta.is_dir() || canonical.parent() != Some(canonical_root.as_path()) {
                return Err("engine_integrity_failed".into());
            }
            if tree_digest(&folder)? != expected.to_lowercase() {
                return Err("engine_integrity_failed".into());
            }
        }
        for support in &spec.support {
            self.verify_file(&self.root.join(&support.file), &support.sha256)?;
        }
        Ok((path, spec.version.clone()))
    }
    fn verify_file(&self, path: &Path, expected: &str) -> Result<(), String> {
        let canonical_root = self
            .root
            .canonicalize()
            .map_err(|_| "engine_not_installed")?;
        if !path
            .canonicalize()
            .map_err(|_| "engine_not_installed")?
            .starts_with(&canonical_root)
        {
            return Err("engine_integrity_failed".into());
        }
        let meta = std::fs::symlink_metadata(path).map_err(|_| "engine_not_installed")?;
        if !meta.is_file() || meta.len() > 1024 * 1024 * 1024 {
            return Err("engine_integrity_failed".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o022 != 0 {
                return Err("engine_permissions_invalid".into());
            }
        }
        let mut file = std::fs::File::open(path).map_err(|_| "engine_unreadable")?;
        let mut hash = Sha256::new();
        let mut chunk = [0u8; 65536];
        loop {
            let n = file.read(&mut chunk).map_err(|_| "engine_unreadable")?;
            if n == 0 {
                break;
            }
            hash.update(&chunk[..n]);
        }
        if enigm_scan_core::hex(&hash.finalize()) != expected.to_lowercase() {
            return Err("engine_integrity_failed".into());
        }
        Ok(())
    }
    /// Whether an engine is present and intact. Each engine's files are read
    /// once per run of the app for this: the answer is kept, and a second
    /// question waits for the first instead of reading them again.
    pub fn available(&self, id: &str) -> bool {
        let Ok(mut checked) = self.checked.lock() else {
            return self.resolve(id).is_ok();
        };
        *checked
            .entry(id.to_string())
            .or_insert_with(|| self.resolve(id).is_ok())
    }
}
pub fn mvt_args(
    device: &str,
    evidence: &Path,
    output: &Path,
    iocs: &Path,
) -> Result<Vec<String>, String> {
    let bugreport = device == "android" && evidence.is_file();
    let command = match device {
        "ios" => "check-backup",
        "android" if bugreport => "check-bugreport",
        "android" => "check-androidqf",
        _ => return Err("invalid_device".into()),
    };
    let mut args = vec![
        device.into(),
        "--disable-update-check".into(),
        "--disable-indicator-update-check".into(),
        command.into(),
        "--output".into(),
        output.to_string_lossy().into_owned(),
        "--iocs".into(),
        iocs.to_string_lossy().into_owned(),
    ];
    if device == "android" && !bugreport {
        args.push("--non-interactive".into())
    }
    args.push(evidence.to_string_lossy().into_owned());
    Ok(args)
}
/// The published indicators, in the format the forensic engine reads.
const STIX_FILE: &str = "indicators.stix2";
pub fn write_stix(rules: &VerifiedRules, workspace: &Path) -> Result<(), String> {
    let objects:Vec<_>=rules.rules().iter().map(|r|{
        // Values were validated at verification: free text cannot contain
        // `=`, quotes, brackets or control characters (see rules::normalize).
        let pattern = match r.kind {
            Kind::Domain => format!("[domain-name:value = '{}']", r.value),
            Kind::Ip => format!(
                "[{}-addr:value = '{}']",
                if r.value.contains(':') { "ipv6" } else { "ipv4" },
                r.value
            ),
            Kind::Sha256 => format!("[file:hashes.'SHA-256' = '{}']", r.value),
            Kind::ProcessName => format!("[process:name = '{}']", r.value),
            Kind::Email => format!("[email-addr:value = '{}']", r.value),
            Kind::FileName => format!("[file:name = '{}']", r.value),
            Kind::FilePath => format!("[file:path = '{}']", r.value),
            Kind::AppId => format!("[app:id = '{}']", r.value),
            Kind::AppCertSha256 => format!("[app:cert.sha256 = '{}']", r.value),
            Kind::AppCertSha1 => format!("[app:cert.sha1 = '{}']", r.value),
            Kind::AndroidProperty => format!("[android-property:name = '{}']", r.value),
            Kind::ConfigurationProfileId => {
                format!("[configuration-profile:id = '{}']", r.value)
            }
        };
        // Deterministic UUIDv4-shaped IDs from rule IDs. Data values are normalized at verification.
        let hash=enigm_scan_core::hex(&Sha256::digest(r.id.as_bytes()));let id=format!("indicator--{}-{}-4{}-a{}-{}",&hash[0..8],&hash[8..12],&hash[13..16],&hash[17..20],&hash[20..32]);
        serde_json::json!({"type":"indicator","spec_version":"2.1","id":id,"created":"2026-10-25T00:00:00Z","modified":"2026-10-25T00:00:00Z","valid_from":"2026-10-25T00:00:00Z","pattern_type":"stix","pattern":pattern,"name":r.id,"external_references":[{"source_name":"published research","url":r.source}]})
    }).collect();
    let bundle = serde_json::json!({"type":"bundle","id":"bundle--45f4475b-d00a-4fa4-8e43-e5dac3284143","objects":objects});
    let bytes = serde_json::to_vec(&bundle).map_err(|_| "stix_failed")?;
    fresh_file::write(workspace, STIX_FILE, &bytes).map_err(|_| "stix_failed".into())
}
/// Largest file of one MVT module's alerts that is read, and the most alerts
/// taken from it: a phone whose whole history visited one published address
/// repeats it in every record.
const MAX_ALERT_FILE: u64 = 256 * 1024 * 1024;
const MAX_ALERTS: usize = 1_000_000;
pub fn analyze_mvt(
    catalog: &Catalog,
    device: &str,
    evidence: &Path,
    workspace: &Path,
    rules: &VerifiedRules,
    cancel: &AtomicBool,
    report: &mut Report,
) -> Result<(), String> {
    let id = if device == "ios" {
        "mvt-ios"
    } else {
        "mvt-android"
    };
    let (program, version) = catalog.resolve(id)?;
    if version != "2026.12.17" {
        return Err("engine_version_unsupported".into());
    }
    let output = workspace.join("mvt");
    std::fs::create_dir(&output).map_err(|_| "workspace_failed")?;
    let iocs = workspace.join(STIX_FILE);
    write_stix(rules, workspace)?;
    let result = process::run(
        &program,
        &mvt_args(device, evidence, &output, &iocs)?,
        workspace,
        cancel,
        // MVT reads every record of the backup; a 2 TB phone needs hours.
        Duration::from_secs(24 * 3600),
        process::Policy::Parser,
    )?;
    report.engines.push(Engine {
        name: id.into(),
        version: version.clone(),
    });
    if result.code != Some(0) {
        return Err("mvt_failed".into());
    }
    let coverage = control_file::read_bounded(workspace, "mvt-coverage.json", 128 * 1024).map_err(
        |error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                "mvt_coverage_invalid"
            } else {
                "mvt_coverage_missing"
            }
        },
    )?;
    let coverage = apply_coverage(&coverage, report)?;
    let inventory = control_file::read_bounded(
        workspace,
        crate::acquire::ANDROID_INVENTORY,
        crate::acquire::ANDROID_INVENTORY_BYTES,
    )
    .ok()
    .and_then(|bytes| serde_json::from_slice::<Inventory>(&bytes).ok());
    let mut routine = Routine::default();
    let mut parsed = 0;
    let mut alerts = 0;
    let mut dropped = 0;
    let mut unread: Vec<String> = Vec::new();
    for entry in walkdir::WalkDir::new(&output)
        .follow_links(false)
        .max_depth(4)
        .into_iter()
        .take(10000)
    {
        let entry = entry.map_err(|_| "mvt_output_invalid")?;
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if !name.ends_with("_detected.json") {
            continue;
        }
        // One module's alerts that cannot be read are a gap of that module:
        // the others, and Enigm's own analysis below, still run.
        let module = name.trim_end_matches("_detected.json").to_string();
        let data = entry
            .metadata()
            .ok()
            .filter(|meta| meta.len() <= MAX_ALERT_FILE)
            .and_then(|_| std::fs::read(entry.path()).ok());
        let Some(data) = data else {
            unread.push(module);
            continue;
        };
        let parsed_alerts = parse_alerts_with_rules(
            &data,
            &version,
            rules.version(),
            Some(rules),
            inventory.as_ref(),
            &mut routine,
            device == "ios",
        );
        let Ok(items) = parsed_alerts else {
            unread.push(module);
            continue;
        };
        parsed += 1;
        alerts += items.len();
        for f in items {
            if report.findings.iter().any(|existing| existing.id == f.id) {
                continue;
            }
            if report.findings.len() < 500 {
                report.findings.push(f)
            } else {
                dropped += 1;
            }
        }
    }
    report.check("mvt_alert_import","completed",&format!("{parsed} alert output files parsed; {alerts} alerts returned. See each module check for actual extraction and indicator coverage."));
    if !unread.is_empty() {
        unread.sort();
        report.check(
            "mvt_alerts_unread",
            "failed",
            &format!(
                "The results of {} MVT module(s) could not be read: {}.",
                unread.len(),
                bounded(&unread.join(", "), 600)
            ),
        );
    }
    // Enigm's own analysis of MVT's extracted records: impersonating links in
    // messages and browsers, and configuration profiles able to intercept.
    enigm_scan_core::extractions::analyze(&output, report);
    enigm_scan_core::extractions::file_names(&output, rules, report);
    if device == "ios" {
        enigm_scan_core::platform::ios(&output, rules, report);
        // How spyware has worked, in MVT's extraction and in the backup's
        // files, next to the crash reports read over USB.
        enigm_scan_core::ios_backup::analyze(
            &output,
            evidence,
            &workspace.join(crate::acquire::IOS_DIAGNOSTICS),
            report,
        );
    }
    report.check("mvt_routine_alerts", "completed", &format!("{} MVT heuristics omitted as routine on ordinary phones: app updates and uninstalls, the manufacturer's own accessibility services, apps from known stores allowed to install updates, the USB debugging session used by this scan, apps from Apple's TestFlight beta channel, and configuration profiles being installed or removed (the profiles themselves are checked). None matched a signed indicator; indicator matches are never omitted.", routine.omitted));
    if let Some(on) = routine.lockdown {
        report.check(
            "ios_lockdown_mode",
            "completed",
            if on {
                "Lockdown Mode is on: Apple's strongest protection against mercenary spyware."
            } else {
                "Lockdown Mode is off. People at risk of targeted spyware can turn it on in Settings, Privacy & Security."
            },
        );
    }
    // MVT's notice of an old security patch, unless the update check of the
    // Android inventory already said it with the bulletin and exploited
    // vulnerabilities (a phone scanned over USB).
    if let Some(patch) = routine.security_patch.filter(|_| {
        !report
            .checks
            .iter()
            .any(|c| c.id == "android_security_update")
    }) {
        report.check("android_security_patch", "completed", &format!("{patch} Install the latest system update; an outdated phone is easier to attack, but this is not a sign of spyware."));
    }
    if dropped > 0 {
        report.check(
            "mvt_alert_limit",
            "skipped",
            "Report findings are capped at 500.",
        )
    }
    coverage.summary(unread.len(), report);
    report.limitations.push("MVT exit success does not prove all artifact modules completed. Encrypted, absent or unsupported artifacts may be skipped by the engine.".into());
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleCoverage {
    module: String,
    extraction: String,
    indicators: String,
}
/// How many modules read the phone and compared what they found, out of all
/// that were to run, and how many failed.
#[derive(Debug, Default)]
struct Coverage {
    modules: usize,
    read: usize,
    /// The list of an iPhone copy's files was read. It names them, and says
    /// nothing of what they hold.
    list: bool,
    failed: usize,
}
impl Coverage {
    /// The check the verdict rests on. MVT ends without an error also when its
    /// modules read nothing, so it is completed only when some of them read
    /// data and compared it, and no more were lost than worked. `unread` are
    /// the modules whose alerts could not be read: their result is not known.
    fn summary(&self, unread: usize, report: &mut Report) {
        let read = self.read.saturating_sub(unread);
        let failed = (self.failed + unread).min(self.modules);
        let enough = read > usize::from(self.list) && failed <= read;
        report.check(
            "mvt_artifact_analysis",
            if enough { "completed" } else { "failed" },
            &format!(
                "MVT modules that read data of this phone and compared it with known indicators: {read}; with nothing to read or compare: {}; failed: {failed}.{}",
                self.modules.saturating_sub(read + failed),
                if enough {
                    ""
                } else {
                    " Too little was read to say that nothing was found."
                }
            ),
        );
    }
}
fn apply_coverage(bytes: &[u8], report: &mut Report) -> Result<Coverage, String> {
    if bytes.len() > 128 * 1024 {
        return Err("mvt_coverage_invalid".into());
    }
    let modules: Vec<ModuleCoverage> =
        serde_json::from_slice(bytes).map_err(|_| "mvt_coverage_invalid")?;
    if modules.is_empty() || modules.len() > 250 {
        return Err("mvt_no_modules".into());
    }
    let mut names = HashSet::new();
    for module in &modules {
        if module.module.is_empty()
            || module.module.len() > 100
            || !module
                .module
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || !names.insert(&module.module)
            || !["completed", "empty", "skipped", "failed"].contains(&module.extraction.as_str())
            || !["completed", "none", "skipped", "failed"].contains(&module.indicators.as_str())
        {
            return Err("mvt_coverage_invalid".into());
        }
    }
    let mut coverage = Coverage {
        modules: modules.len(),
        ..Coverage::default()
    };
    for module in modules {
        if module.extraction == "completed" && module.indicators == "completed" {
            coverage.read += 1;
            coverage.list |= module.module == "Manifest";
        }
        let status = if module.extraction == "failed" || module.indicators == "failed" {
            coverage.failed += 1;
            "failed"
        } else if module.extraction == "skipped" || module.indicators == "skipped" {
            "skipped"
        } else {
            "completed"
        };
        report.check(&format!("mvt_{}", module.module), status,
            &format!("Extraction: {}; indicator matching: {}. Completion means the module returned; it does not imply every device artifact was accessible.", module.extraction, module.indicators));
    }
    Ok(coverage)
}
#[derive(Deserialize)]
struct Alert {
    level: String,
    module: String,
    message: String,
    event_time: Option<String>,
    event: serde_json::Value,
    #[serde(default)]
    matched_indicator: serde_json::Value,
}
/// MVT heuristics that fire on ordinary phones: package updates and
/// uninstalls, the manufacturer's own accessibility services, apps from known
/// stores that may install updates, the USB debugging session this scan
/// itself uses, and configuration profiles being installed or removed. They are counted, never silently dropped, and never applied
/// to an alert that matches a signed indicator.
#[derive(Default)]
pub struct Routine {
    pub omitted: usize,
    pub security_patch: Option<String>,
    /// iPhone's Lockdown Mode, when MVT reported it.
    pub lockdown: Option<bool>,
}
impl Routine {
    fn absorb(
        &mut self,
        message: &str,
        event: &serde_json::Value,
        inventory: Option<&Inventory>,
    ) -> bool {
        let package = event
            .get("package_name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let trusted = || inventory.and_then(|i| i.trusted(package)) == Some(true);
        let routine = if message.starts_with("This phone has not received security updates") {
            // Device hygiene, not a sign of spyware: reported as a check.
            self.security_patch = Some(bounded(message, 300));
            return true;
        } else if message.starts_with("Detected uninstall of package")
            || message.starts_with("Detected downgrade of package")
            || message.starts_with("The accessibility dump states")
        {
            true
        } else if message == "Lockdown mode enabled" || message == "Lockdown mode disabled" {
            // iPhone's Lockdown Mode is Apple's strongest protection against
            // this kind of spyware: whether it is on is reported as a check,
            // never as a sign of spyware.
            self.lockdown = Some(message.ends_with("enabled"));
            return true;
        } else if message.starts_with("On ") && message.contains("\" started operation \"") {
            // Configuration profiles being installed or removed: routine
            // (VPNs, work profiles, betas). The profiles themselves are
            // analysed for interception and management in extractions.rs.
            true
        } else if message.starts_with("Suspicious app not installed from the App Store or MDM")
            && event.get("sourceApp").and_then(|v| v.as_str()) == Some("com.apple.TestFlight")
        {
            // TestFlight is Apple's own beta channel: its apps are reviewed by
            // Apple like those of the App Store.
            true
        } else if message.starts_with("Risky package 'com.android.shell'") {
            // ADB runs as com.android.shell: this is the scan's own session.
            true
        } else if message.starts_with("Found accessibility service:")
            || message.contains("risky permission 'REQUEST_INSTALL_PACKAGES'")
        {
            trusted()
        } else {
            message.starts_with("Found suspicious") && message.contains("accessibility_enabled")
        };
        if routine {
            self.omitted += 1;
        }
        routine
    }
}
pub fn parse_alerts(bytes: &[u8], version: &str, bundle: u64) -> Result<Vec<Finding>, String> {
    parse_alerts_with_rules(
        bytes,
        version,
        bundle,
        None,
        None,
        &mut Routine::default(),
        false,
    )
}
fn parse_alerts_with_rules(
    bytes: &[u8],
    version: &str,
    bundle: u64,
    rules: Option<&VerifiedRules>,
    inventory: Option<&Inventory>,
    routine: &mut Routine,
    // Whether MVT's plain dates are UTC, as its iPhone modules write them.
    utc: bool,
) -> Result<Vec<Finding>, String> {
    if bytes.len() as u64 > MAX_ALERT_FILE {
        return Err("mvt_output_limit".into());
    }
    let alerts: Vec<Alert> = serde_json::from_slice(bytes).map_err(|_| "mvt_schema_changed")?;
    if alerts.len() > MAX_ALERTS {
        return Err("mvt_output_limit".into());
    }
    let mut findings: Vec<Finding> = Vec::new();
    // One finding per signed indicator and value, however many of MVT's
    // modules saw it (Safari's history and its site data name one visit).
    let mut seen = Repeats::default();
    for a in alerts {
        let severity = a.level.to_lowercase();
        if !["informational", "low", "medium", "high", "critical"].contains(&severity.as_str())
            || a.module.is_empty()
            || a.message.is_empty()
        {
            return Err("mvt_schema_changed".into());
        }
        // MVT's whole alert, for the finding's identity; the report shows
        // only what a person reads: the message and the value that matched.
        let raw = bounded(
            &format!(
                "{} | {} | indicator={}",
                a.message, a.event, a.matched_indicator
            ),
            1800,
        );
        let message = if utc {
            utc_dates(&a.message)
        } else {
            a.message.clone()
        };
        let evidence = readable(&message, &a.matched_indicator);
        let hash = enigm_scan_core::hex(&Sha256::digest(
            format!(
                "{}{}{}",
                a.module,
                raw,
                a.event_time.as_deref().unwrap_or("")
            )
            .as_bytes(),
        ));
        let timestamp = event_date(a.event_time.as_deref(), &a.event, utc);
        let matched_rule = rules.and_then(|rules| {
            let value = a.matched_indicator.get("value")?.as_str()?;
            let kind = match a.matched_indicator.get("type")?.as_str()? {
                "domains" if value.parse::<std::net::IpAddr>().is_ok() => Kind::Ip,
                "domains" => Kind::Domain,
                "ips" => Kind::Ip,
                "files_sha256" => Kind::Sha256,
                "processes" => Kind::ProcessName,
                "emails" => Kind::Email,
                "file_names" => Kind::FileName,
                "file_paths" => Kind::FilePath,
                "app_ids" => Kind::AppId,
                // MVT keeps SHA-1 and SHA-256 certificates in one list.
                "app_cert_hashes" if value.len() == 40 => Kind::AppCertSha1,
                "app_cert_hashes" => Kind::AppCertSha256,
                "ios_profile_ids" => Kind::ConfigurationProfileId,
                "android_property_names" => Kind::AndroidProperty,
                _ => return None,
            };
            rules.matches(kind, value).first().map(|rule| {
                (
                    rule.id.clone(),
                    rule.family().map(str::to_owned),
                    rule.confidence(rules.issued_at()),
                    rule.evidence(rules.issued_at()),
                )
            })
        });
        let (matched_rule, family, rule_confidence, evidence_class) = match matched_rule {
            Some((rule, family, confidence, class)) => {
                (Some(rule), family, confidence, Some(class))
            }
            None => (None, None, "low", None),
        };
        // The finding ID stays derived from MVT's own alert text.
        let evidence = match &family {
            Some(family) => bounded(&format!("{evidence} — {family}"), 1800),
            None => evidence,
        };
        if matched_rule.is_none() && routine.absorb(&a.message, &a.event, inventory) {
            continue;
        }
        // Apple's own threat notification, received in Messages: Apple
        // detected an attack by mercenary spyware. A detection, the strongest
        // there is, not a heuristic.
        if a.message
            .starts_with("Apple warning about state-sponsored attack received")
        {
            findings.push(Finding {
                id: format!("mvt.{hash}"),
                category: "apple_threat_notification".into(),
                source: "https://support.apple.com/102174".into(),
                // The notice and its date; the message itself stays out.
                evidence: bounded(&message, 300),
                severity: "critical".into(),
                confidence: "high".into(),
                timestamp,
                rule: "apple.threat_notification".into(),
                rule_version: format!("{version}; bundle {bundle}"),
                subject: None,
                techniques: Vec::new(),
                limitations: vec!["Apple sends this notification when it detects an attack by mercenary spyware against the phone. Apple does not say how it found it or whether the attack succeeded.".into()],
                recommendation: "Follow the steps in Apple's message, turn on Lockdown Mode and ask for expert help right away. Do not reset the phone before an expert has seen it.".into(),
            });
            continue;
        }
        // Only an alert tied to a signed indicator is a detection. MVT's
        // heuristics (unusual settings, sideloaded or rooting apps…) are
        // review points under `mvt.heuristic.*` with low confidence.
        let historical = evidence_class == Some(enigm_scan_core::rules::Evidence::Historical);
        let site = product_site(evidence_class, &a.module, family.as_deref());
        let (rule, confidence, limitation, recommendation) =
            framing(matched_rule, site, historical, rule_confidence, &hash);
        // Alerts about an app name its package: grouped with the app's other findings.
        let subject = a
            .event
            .get("package_name")
            .and_then(|v| v.as_str())
            .filter(|p| !p.is_empty() && p.len() <= 255 && p.contains('.'))
            .map(|p| format!("app {p}"));
        if seen.merge(
            &mut findings,
            &rule,
            &a.matched_indicator,
            site,
            historical,
            &evidence,
        ) {
            continue;
        }
        findings.push(Finding {
            id: format!("mvt.{hash}"),
            category: category(historical, site, &a.module),
            source: "https://github.com/mvt-project/mvt".into(),
            evidence,
            severity: if historical || site != Site::Neither {
                "low".into()
            } else {
                severity
            },
            confidence: confidence.into(),
            timestamp,
            rule,
            rule_version: format!("{version}; bundle {bundle}"),
            subject,
            techniques: Vec::new(),
            limitations: vec![limitation.into()],
            recommendation: recommendation.into(),
        });
    }
    Ok(findings)
}
/// When the event of an alert happened. MVT's iPhone modules write their
/// dates in UTC without saying so, and most leave them in the record they
/// matched rather than in the alert. Android records use the phone's own
/// clock, whose zone is not known: only a complete date counts there.
fn event_date(time: Option<&str>, event: &serde_json::Value, utc: bool) -> Option<String> {
    let complete = |s: &&str| {
        time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).is_ok()
    };
    if !utc {
        return time.filter(complete).map(str::to_owned);
    }
    [
        time,
        event.get("isodate").and_then(|v| v.as_str()),
        event.get("first_isodate").and_then(|v| v.as_str()),
    ]
    .into_iter()
    .flatten()
    .find_map(enigm_scan_core::extractions::utc_date)
}
/// MVT's plain UTC dates inside a message (`2026-04-15 06:20:02.000000`) as
/// complete ones, which the report shows in the reader's own time.
fn utc_dates(message: &str) -> String {
    const LENGTH: usize = "2026-04-15 06:20:02.000000".len();
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(next) = rest.chars().next() {
        let date = rest
            .get(..LENGTH)
            .filter(|d| d.is_ascii() && d.as_bytes()[19] == b'.')
            .and_then(enigm_scan_core::extractions::utc_date);
        let taken = if let Some(date) = date {
            out.push_str(&date);
            LENGTH
        } else {
            out.push(next);
            next.len_utf8()
        };
        rest = &rest[taken..];
    }
    out
}
/// What the report shows of an alert: MVT's message, and the value that
/// matched when the message does not already name it.
fn readable(message: &str, indicator: &serde_json::Value) -> String {
    let value = indicator
        .get("value")
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty() && !message.contains(*v));
    bounded(
        &match value {
            Some(value) => format!("{message} ({value})"),
            None => message.to_string(),
        },
        1800,
    )
}
/// How an alert reads: its rule, confidence, limitation and recommendation,
/// from whether it matched a signed indicator and what kind of sighting it is.
/// How a stalkerware or monitoring product's own domain was seen, when it
/// was seen only where it installs nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Site {
    Visited,
    Mentioned,
    Neither,
}
/// The report's category of an MVT alert.
fn category(historical: bool, site: Site, module: &str) -> String {
    match site {
        _ if historical => "historical_indicator".into(),
        Site::Visited => "visited_stalkerware_site".into(),
        Site::Mentioned => "mentioned_indicator".into(),
        Site::Neither => bounded(&format!("MVT {module}"), 200),
    }
}
fn framing(
    matched_rule: Option<String>,
    site: Site,
    historical: bool,
    rule_confidence: &'static str,
    hash: &str,
) -> (String, &'static str, &'static str, &'static str) {
    match matched_rule {
        Some(rule) if site == Site::Mentioned => (
            rule,
            "low",
            enigm_scan_core::ios_backup::MENTION_LIMITATION,
            enigm_scan_core::ios_backup::MENTION_RECOMMENDATION,
        ),
        Some(rule) if site == Site::Visited => (
            rule,
            "low",
            "Review point: the browser kept a visit to the website of a stalkerware or monitoring product. Visiting a website installs nothing; it can also be someone researching such products.",
            "If you did not visit this site, someone else with access to the phone may have. Check the apps installed and the accounts signed in, and ask a support organisation for help if you feel watched.",
        ),
        // Old infrastructure: a point to review with its date.
        Some(rule) if historical => (
            rule,
            rule_confidence,
            "MVT alert matching a domain or address published years ago: it may belong to someone else today. A match in old messages or history still points to that time.",
            "Check when this was seen. If it is recent and you do not recognise it, have the phone reviewed by an expert; an old visit to an address that has since changed hands is not a sign of infection.",
        ),
        Some(rule) => (
            rule,
            rule_confidence,
            "MVT alert matching a signed indicator, reproduced with its original severity. A match does not independently confirm infection; missing or timezone-ambiguous event timestamps are omitted.",
            "Preserve the evidence and obtain expert review before taking destructive action.",
        ),
        None => (
            format!("mvt.heuristic.{}", &hash[..24]),
            "low",
            "MVT heuristic without a known spyware or stalkerware indicator. It flags configurations or apps worth reviewing and is common on devices that are not infected.",
            "Check whether you recognise this app or setting. If you do not, review it with an expert.",
        ),
    }
}
/// The finding already made for each signed indicator and value, so that
/// the same value seen by several of MVT's modules is one finding. Only
/// sightings judged alike are joined: a website visit kept by the browser
/// never hides the same domain among the phone's connections.
#[derive(Default)]
struct Repeats(std::collections::HashMap<String, (usize, String, usize)>);
impl Repeats {
    /// Adds a sighting to the finding it repeats and returns true, or
    /// records it as new (it is pushed next) and returns false.
    fn merge(
        &mut self,
        findings: &mut [Finding],
        rule: &str,
        indicator: &serde_json::Value,
        site: Site,
        historical: bool,
        evidence: &str,
    ) -> bool {
        let value = indicator
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if value.is_empty() {
            return false;
        }
        let key = format!("{rule}\0{value}\0{site:?}\0{historical}");
        if let Some((index, base, more)) = self.0.get_mut(&key) {
            *more += 1;
            findings[*index].evidence = bounded(&format!("{base}; seen {more} more time(s)"), 1800);
            return true;
        }
        self.0
            .insert(key, (findings.len(), evidence.to_string(), 0));
        false
    }
}
/// A recent stalkerware or monitoring product's domain seen only where it
/// installs nothing. In what a browser kept (history, site data, favicons),
/// someone visited its website; in a message (SMS, iMessage, WhatsApp),
/// someone wrote or sent its name. Its servers in connections or apps stay
/// detections, and so does any mercenary spyware domain, which in the
/// history or a message is the trace of an exploit link: that is how such
/// spyware is delivered.
fn product_site(
    class: Option<enigm_scan_core::rules::Evidence>,
    module: &str,
    family: Option<&str>,
) -> Site {
    let product = class == Some(enigm_scan_core::rules::Evidence::Network)
        && family.is_some_and(|f| f.ends_with("(stalkerware)") || f.ends_with("(watchware)"));
    if !product {
        Site::Neither
    } else if browser_module(module) {
        Site::Visited
    } else if message_module(module) {
        Site::Mentioned
    } else {
        Site::Neither
    }
}
/// MVT modules that read messages: SMS and iMessage, WhatsApp, their
/// attachments' names.
fn message_module(module: &str) -> bool {
    let module = module.to_ascii_lowercase();
    ["sms", "imessage", "whatsapp", "message"]
        .iter()
        .any(|part| module.contains(part))
}
/// MVT modules that read what a browser kept: visits, site data, favicons.
fn browser_module(module: &str) -> bool {
    let module = module.to_ascii_lowercase();
    [
        "history", "favicon", "safari", "webkit", "chrome", "firefox", "browser",
    ]
    .iter()
    .any(|part| module.contains(part))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mvt_never_enables_external_analysis() {
        let args = mvt_args(
            "android",
            Path::new("/evidence"),
            Path::new("/output"),
            Path::new("/rules"),
        )
        .unwrap();
        assert!(args.contains(&"--disable-update-check".into()));
        assert!(args.contains(&"--disable-indicator-update-check".into()));
        assert!(args.contains(&"--non-interactive".into()));
        assert!(!args.contains(&"--virustotal".into()));
        assert!(!args.contains(&"--load-module".into()))
    }
    /// The iPhone helper wrote in the folder before the indicators are left
    /// there for the forensic engine.
    #[cfg(unix)]
    #[test]
    fn the_indicators_never_follow_a_link_left_in_the_workspace() {
        let bytes = include_bytes!("../../../src-tauri/resources/intelligence/bundle-v3.json");
        let key = include_bytes!("../../../src-tauri/resources/intelligence/public-key.bin");
        let release: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../intelligence/release.json")).unwrap();
        let rules =
            VerifiedRules::verify(bytes, key, release["issuedAt"].as_i64().unwrap(), 1).unwrap();
        let root = tempfile::tempdir().unwrap();
        let work = root.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let kept = root.path().join("kept.txt");
        std::fs::write(&kept, "kept").unwrap();
        std::os::unix::fs::symlink(&kept, work.join(STIX_FILE)).unwrap();
        write_stix(&rules, &work).unwrap();
        assert_eq!(std::fs::read(&kept).unwrap(), b"kept");
        let written = std::fs::read(work.join(STIX_FILE)).unwrap();
        let bundle: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(bundle["type"], "bundle");
    }
    #[test]
    fn routine_heuristics_are_counted_but_not_reported() {
        use enigm_scan_core::android::Package;
        let inventory = Inventory {
            packages: vec![
                Package {
                    id: "com.nothing.launcher".into(),
                    path: "/system/app/L/L.apk".into(),
                    system: true,
                    ..Default::default()
                },
                Package {
                    id: "com.spy.helper".into(),
                    path: "/data/app/~~a==/s-1==/base.apk".into(),
                    ..Default::default()
                },
                Package {
                    id: "org.mozilla.firefox".into(),
                    path: "/data/app/~~b==/f-1==/base.apk".into(),
                    installer: Some("com.android.vending".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let alerts = serde_json::json!([
            {"level":"MEDIUM","module":"battery_daily","message":"Detected uninstall of package com.x (vers 0)","event":{"package_name":"com.x"}},
            {"level":"MEDIUM","module":"battery_daily","message":"Detected downgrade of package com.y from vers 3 to vers 2","event":{"package_name":"com.y"}},
            {"level":"MEDIUM","module":"appops","message":"Risky package 'com.android.shell' had 'X' permission set to 'allow' at 2026","event":{"package_name":"com.android.shell"}},
            {"level":"MEDIUM","module":"accessibility","message":"Found accessibility service: \"com.nothing.launcher/.A\" (enabled)","event":{"package_name":"com.nothing.launcher"}},
            {"level":"MEDIUM","module":"appops","message":"Package 'org.mozilla.firefox' had risky permission 'REQUEST_INSTALL_PACKAGES' set to 'allow' at 2026","event":{"package_name":"org.mozilla.firefox"}},
            {"level":"MEDIUM","module":"getprop","message":"This phone has not received security updates for more than six months (last update: 2025-01-05).","event":{}},
            {"level":"MEDIUM","module":"accessibility","message":"Found accessibility service: \"com.spy.helper/.A\" (enabled)","event":{"package_name":"com.spy.helper"}},
            {"level":"MEDIUM","module":"packages","message":"Found an installed package related to rooting/jailbreaking: \"com.topjohnwu.magisk\"","event":{"package_name":"com.topjohnwu.magisk"}},
            {"level":"LOW","module":"global_preferences","message":"Lockdown mode enabled","event":{"entry":"LDMGlobalEnabled","value":true}},
            {"level":"LOW","module":"profile_events","message":"On 2026-11-20 10:00:00 process \"profiled\" started operation \"install\" of profile \"com.example.vpn\"","event":{}},
            {"level":"MEDIUM","module":"applications","message":"Suspicious app not installed from the App Store or MDM: com.example.beta","event":{"sourceApp":"com.apple.TestFlight"}},
            {"level":"MEDIUM","module":"applications","message":"Suspicious app not installed from the App Store or MDM: com.example.other","event":{"sourceApp":"com.example.installer"}},
            {"level":"HIGH","module":"sms","message":"Apple warning about state-sponsored attack received on 2026-11-20 10:00:00","event":{}}
        ]);
        let mut routine = Routine::default();
        let findings = parse_alerts_with_rules(
            &serde_json::to_vec(&alerts).unwrap(),
            "2026.12.17",
            1,
            None,
            Some(&inventory),
            &mut routine,
            true,
        )
        .unwrap();
        // A sideloaded app with accessibility, a rooting app and an iPhone app
        // from an unknown installer stay as review points; Apple's threat
        // notification is a critical detection.
        assert_eq!(findings.len(), 4);
        let apple = findings
            .iter()
            .find(|f| f.category == "apple_threat_notification")
            .unwrap();
        assert_eq!(
            (apple.severity.as_str(), apple.rule.as_str()),
            ("critical", "apple.threat_notification")
        );
        assert!(findings
            .iter()
            .filter(|f| f.category != "apple_threat_notification")
            .all(|f| f.rule.starts_with("mvt.heuristic.")));
        assert!(findings[0].evidence.contains("com.spy.helper"));
        // Profile events are routine; Lockdown Mode, like the security patch,
        // becomes a check of its own. Neither is a point to review.
        assert_eq!(routine.omitted, 7);
        assert!(findings
            .iter()
            .any(|f| f.evidence.contains("com.example.other")));
        assert!(!findings
            .iter()
            .any(|f| f.evidence.contains("com.example.beta")));
        assert_eq!(routine.lockdown, Some(true));
        assert!(routine.security_patch.unwrap().contains("2025-01-05"));
        // Without an inventory, accessibility services are never assumed trusted.
        let mut routine = Routine::default();
        let kept = parse_alerts_with_rules(
            &serde_json::to_vec(&alerts).unwrap(),
            "2026.12.17",
            1,
            None,
            None,
            &mut routine,
            true,
        )
        .unwrap();
        assert_eq!(kept.len(), 6);
    }
    #[test]
    fn parses_actual_v3_alert_shape() {
        let bytes=br#"[{"level":"HIGH","module":"safari","message":"synthetic test match","event_time":"2026-10-25T10:00:00Z","event":{"url":"https://test.invalid"},"matched_indicator":null}]"#;
        let f = parse_alerts(bytes, "2026.12.17", 1).unwrap();
        assert_eq!(f[0].severity, "high");
        // No signed indicator matched: a review point, not a detection.
        assert_eq!(f[0].confidence, "low");
        assert!(f[0].rule.starts_with("mvt.heuristic."));
        assert!(f[0].timestamp.is_some())
    }
    #[test]
    fn one_indicator_seen_by_several_mvt_modules_is_one_finding() {
        let bytes = include_bytes!("../../../src-tauri/resources/intelligence/bundle-v3.json");
        let key = include_bytes!("../../../src-tauri/resources/intelligence/public-key.bin");
        let release: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../intelligence/release.json")).unwrap();
        let rules =
            VerifiedRules::verify(bytes, key, release["issuedAt"].as_i64().unwrap(), 1).unwrap();
        let hash = rules
            .rules()
            .iter()
            .find(|r| r.kind == Kind::Sha256 && !r.watchware())
            .unwrap()
            .value
            .clone();
        let alert = serde_json::json!([
            {"level":"HIGH","module":"files","message":"m1","event":{"a":1},
             "matched_indicator":{"type":"files_sha256","value":hash}},
            {"level":"HIGH","module":"processes","message":"m2","event":{"b":2},
             "matched_indicator":{"type":"files_sha256","value":hash}},
            {"level":"HIGH","module":"manifest","message":"m3","event":{"c":3},
             "matched_indicator":{"type":"files_sha256","value":hash}}
        ]);
        let findings = parse_alerts_with_rules(
            &serde_json::to_vec(&alert).unwrap(),
            "2026.12.17",
            rules.version(),
            Some(&rules),
            None,
            &mut Routine::default(),
            true,
        )
        .unwrap();
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0].evidence.ends_with("; seen 2 more time(s)"),
            "{}",
            findings[0].evidence
        );
    }

    #[test]
    fn a_visit_to_a_stalkerware_website_is_a_review_point_but_its_server_is_not() {
        let bytes = include_bytes!("../../../src-tauri/resources/intelligence/bundle-v3.json");
        let key = include_bytes!("../../../src-tauri/resources/intelligence/public-key.bin");
        let release: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../intelligence/release.json")).unwrap();
        let rules =
            VerifiedRules::verify(bytes, key, release["issuedAt"].as_i64().unwrap(), 1).unwrap();
        let stalkerware = rules
            .rules()
            .iter()
            .find(|r| {
                r.kind == Kind::Domain
                    && r.family().is_some_and(|f| f.ends_with("(stalkerware)"))
                    && r.evidence(rules.issued_at()) == enigm_scan_core::rules::Evidence::Network
            })
            .unwrap()
            .value
            .clone();
        let mercenary = rules
            .rules()
            .iter()
            .find(|r| {
                r.kind == Kind::Domain
                    && r.family()
                        .is_some_and(|f| !f.contains("stalkerware") && !f.contains("watchware"))
                    && r.evidence(rules.issued_at()) == enigm_scan_core::rules::Evidence::Network
            })
            .unwrap()
            .value
            .clone();
        let alert = serde_json::json!([
            {"level":"HIGH","module":"safari_history","message":"visit","event":{},
             "matched_indicator":{"type":"domains","value":stalkerware}},
            {"level":"HIGH","module":"datausage","message":"server","event":{},
             "matched_indicator":{"type":"domains","value":stalkerware}},
            {"level":"HIGH","module":"safari_history","message":"exploit link","event":{},
             "matched_indicator":{"type":"domains","value":mercenary}},
            {"level":"HIGH","module":"sms","message":"named in a message","event":{},
             "matched_indicator":{"type":"domains","value":stalkerware}},
            {"level":"HIGH","module":"sms","message":"exploit link in a message","event":{},
             "matched_indicator":{"type":"domains","value":mercenary}}
        ]);
        let findings = parse_alerts_with_rules(
            &serde_json::to_vec(&alert).unwrap(),
            "2026.12.17",
            rules.version(),
            Some(&rules),
            None,
            &mut Routine::default(),
            true,
        )
        .unwrap();
        assert_eq!(findings[0].category, "visited_stalkerware_site");
        assert_eq!(findings[0].severity, "low");
        assert_ne!(findings[1].category, "visited_stalkerware_site");
        assert_ne!(findings[2].category, "visited_stalkerware_site");
        assert_ne!(findings[2].severity, "low");
        assert_eq!(findings[3].category, "mentioned_indicator");
        assert_eq!(findings[3].severity, "low");
        // The mercenary link in a message joins its detection.
        assert_eq!(findings.len(), 4);
        assert!(findings[2].evidence.ends_with("seen 1 more time(s)"));
    }

    #[test]
    fn mvt_matches_of_old_domains_are_review_points_and_exact_traces_stay_high() {
        let bytes = include_bytes!("../../../src-tauri/resources/intelligence/bundle-v3.json");
        let key = include_bytes!("../../../src-tauri/resources/intelligence/public-key.bin");
        let release: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../intelligence/release.json")).unwrap();
        let rules =
            VerifiedRules::verify(bytes, key, release["issuedAt"].as_i64().unwrap(), 1).unwrap();
        // Amnesty published this Pegasus domain in 2018.
        let old = rules.matches(Kind::Domain, "blcheck.utensils.pro")[0]
            .value
            .clone();
        let hash = rules
            .rules()
            .iter()
            .find(|r| r.kind == Kind::Sha256 && !r.watchware())
            .unwrap()
            .value
            .clone();
        let alert = serde_json::json!([
            {"level":"HIGH","module":"safari_history","message":"m1","event":{},
             "matched_indicator":{"type":"domains","value":old}},
            {"level":"HIGH","module":"files","message":"m2","event":{},
             "matched_indicator":{"type":"files_sha256","value":hash}}
        ]);
        let findings = parse_alerts_with_rules(
            &serde_json::to_vec(&alert).unwrap(),
            "2026.12.17",
            rules.version(),
            Some(&rules),
            None,
            &mut Routine::default(),
            true,
        )
        .unwrap();
        assert_eq!(findings[0].category, "historical_indicator");
        assert_eq!(findings[0].severity, "low");
        assert_eq!(findings[0].confidence, "low");
        assert_eq!(findings[1].category, "MVT files");
        assert_eq!(findings[1].severity, "high");
        assert_eq!(findings[1].confidence, "high");
    }
    #[test]
    fn only_verified_indicator_identity_can_link_forensic_and_network_findings() {
        let bytes = include_bytes!("../../../src-tauri/resources/intelligence/bundle-v3.json");
        let key = include_bytes!("../../../src-tauri/resources/intelligence/public-key.bin");
        let release: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../intelligence/release.json")).unwrap();
        let rules =
            VerifiedRules::verify(bytes, key, release["issuedAt"].as_i64().unwrap(), 1).unwrap();
        let rule = rules
            .rules()
            .iter()
            .find(|rule| rule.kind == Kind::Domain)
            .unwrap();
        let alert = serde_json::json!([{"level":"HIGH","module":"Safari","message":"synthetic fixture",
            "event_time":"","event":{"isodate":"2026-10-26 11:00:00.000000"},
            "matched_indicator":{"type":"domains","value":rule.value}}]);
        let findings = parse_alerts_with_rules(
            &serde_json::to_vec(&alert).unwrap(),
            "2026.12.17",
            rules.version(),
            Some(&rules),
            None,
            &mut Routine::default(),
            true,
        )
        .unwrap();
        assert_eq!(findings[0].rule, rule.id);
        // MVT's own date, which most of its alerts leave in the record.
        assert_eq!(
            findings[0].timestamp.as_deref(),
            Some("2026-10-26T11:00:00Z")
        );
        let mut unrelated = alert;
        unrelated[0]["matched_indicator"]["value"] = serde_json::json!("untrusted.invalid");
        let findings = parse_alerts_with_rules(
            &serde_json::to_vec(&unrelated).unwrap(),
            "2026.12.17",
            rules.version(),
            Some(&rules),
            None,
            &mut Routine::default(),
            true,
        )
        .unwrap();
        assert_ne!(findings[0].rule, rule.id);
    }
    #[test]
    fn dates_in_a_message_are_complete() {
        assert_eq!(
            utc_dates(
                "Apple warning about state-sponsored attack received on 2026-04-15 06:20:02.000000"
            ),
            "Apple warning about state-sponsored attack received on 2026-04-15T06:20:02Z"
        );
        assert_eq!(utc_dates("móvil 2026-04-15 é"), "móvil 2026-04-15 é");
        // An accent where the date's dot would be.
        let accented = format!("{}é y seis letras", "1".repeat(18));
        assert_eq!(utc_dates(&accented), accented);
        let date = |time, event| event_date(time, &event, true);
        assert_eq!(
            date(
                Some(""),
                serde_json::json!({"isodate": "2026-04-15 06:20:02.000000"})
            )
            .as_deref(),
            Some("2026-04-15T06:20:02Z")
        );
        assert_eq!(date(Some("2026-04-15"), serde_json::json!({})), None);
        // An Android phone's own clock: its zone is not known.
        assert_eq!(
            event_date(
                Some("2026-04-15 06:20:02.000000"),
                &serde_json::json!({}),
                false
            ),
            None
        );
    }
    #[test]
    fn unknown_mvt_schema_fails_closed() {
        assert!(parse_alerts(br#"[{"detected":true}]"#, "2026.12.17", 1).is_err())
    }
    #[test]
    fn missing_or_failed_modules_never_appear_completed() {
        let mut report = Report::new("ios", 1);
        apply_coverage(br#"[{"module":"Safari","extraction":"completed","indicators":"failed"},{"module":"Messages","extraction":"skipped","indicators":"skipped"}]"#, &mut report).unwrap();
        assert_eq!(report.checks[0].status, "failed");
        assert_eq!(report.checks[1].status, "skipped");
        // No data of this kind, or no indicator matching for it, is a completed check.
        let mut done = Report::new("android", 1);
        apply_coverage(br#"[{"module":"Tombstones","extraction":"empty","indicators":"completed"},{"module":"BugReportTimestamps","extraction":"completed","indicators":"none"}]"#, &mut done).unwrap();
        assert!(done.checks.iter().all(|c| c.status == "completed"));
        assert!(apply_coverage(b"[]", &mut report).is_err());
        assert!(apply_coverage(
            br#"[{"module":"Safari","extraction":"unknown","indicators":"completed"}]"#,
            &mut report
        )
        .is_err());
    }
    #[test]
    fn only_modules_that_read_the_phone_support_a_verdict() {
        let summary = |modules: &[(&str, &str)], unread: usize| {
            let coverage: Vec<_> = modules
                .iter()
                .enumerate()
                .map(|(n, (extraction, indicators))| {
                    serde_json::json!({"module": format!("M{n}"), "extraction": extraction, "indicators": indicators})
                })
                .collect();
            let mut report = Report::new("ios", 1);
            apply_coverage(&serde_json::to_vec(&coverage).unwrap(), &mut report)
                .unwrap()
                .summary(unread, &mut report);
            let check = report.checks.pop().unwrap();
            assert_eq!(check.id, "mvt_artifact_analysis");
            (check.status, check.detail)
        };
        const READ: (&str, &str) = ("completed", "completed");
        const EMPTY: (&str, &str) = ("empty", "completed");
        const ABSENT: (&str, &str) = ("skipped", "skipped");
        const FAILED: (&str, &str) = ("failed", "skipped");
        const NOT_COMPARED: (&str, &str) = ("completed", "failed");
        // Nothing read, whatever the reason.
        for modules in [
            &[FAILED, FAILED, FAILED][..],
            &[ABSENT, ABSENT],
            &[EMPTY, ABSENT, EMPTY],
            &[NOT_COMPARED, NOT_COMPARED],
            &[("completed", "none"), FAILED, FAILED],
        ] {
            let (status, detail) = summary(modules, 0);
            assert_eq!(status, "failed", "{modules:?}");
            assert!(detail.contains("compared it with known indicators: 0;"));
            assert!(detail.ends_with("Too little was read to say that nothing was found."));
        }
        // The names of the files of a copy, and none of its files.
        let mut report = Report::new("ios", 1);
        apply_coverage(br#"[{"module":"Manifest","extraction":"completed","indicators":"completed"},{"module":"SMS","extraction":"skipped","indicators":"skipped"}]"#, &mut report)
            .unwrap()
            .summary(0, &mut report);
        assert_eq!(report.checks[2].status, "failed");
        // Most of it lost.
        assert_eq!(summary(&[READ, FAILED, FAILED], 0).0, "failed");
        assert_eq!(summary(&[READ, READ], 2).0, "failed");
        // An ordinary phone: what it does not have is not a failure.
        let (status, detail) = summary(&[READ, READ, EMPTY, ABSENT, FAILED], 0);
        assert_eq!(status, "completed");
        assert_eq!(detail, "MVT modules that read data of this phone and compared it with known indicators: 2; with nothing to read or compare: 2; failed: 1.");
    }
    #[test]
    fn detects_modified_runtime_libraries() {
        let work = tempfile::tempdir().unwrap();
        std::fs::write(work.path().join("adb"), b"synthetic executable").unwrap();
        std::fs::write(work.path().join("support.dll"), b"synthetic support").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["adb", "support.dll"] {
                std::fs::set_permissions(
                    work.path().join(name),
                    std::fs::Permissions::from_mode(0o600),
                )
                .unwrap();
            }
        }
        let manifest = serde_json::to_vec(&serde_json::json!([{
            "id":"adb", "file":"adb", "version":"fixture",
            "sha256":enigm_scan_core::hex(&Sha256::digest(b"synthetic executable")),
            "support":[{"file":"support.dll", "sha256":enigm_scan_core::hex(&Sha256::digest(b"synthetic support"))}]
        }])).unwrap();
        let catalog = Catalog::new(work.path().to_owned(), &manifest).unwrap();
        catalog.resolve("adb").unwrap();
        std::fs::write(work.path().join("support.dll"), b"changed").unwrap();
        assert_eq!(
            catalog.resolve("adb").unwrap_err(),
            "engine_integrity_failed"
        );
    }
    #[cfg(unix)]
    fn fixture_tree(root: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let dir = root.join("engine");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"alpha").unwrap();
        std::fs::write(dir.join("sub/b.bin"), b"beta").unwrap();
        std::fs::write(dir.join("Z.so"), b"Z").unwrap();
        std::os::unix::fs::symlink("../a.txt", dir.join("sub/link")).unwrap();
        for name in ["a.txt", "sub/b.bin", "Z.so"] {
            std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o644))
                .unwrap();
        }
    }
    #[cfg(unix)]
    #[test]
    fn folder_digest_matches_the_build_script() {
        // Same folder and value as scripts/engines/engine_tree.py computes.
        let work = tempfile::tempdir().unwrap();
        fixture_tree(work.path());
        assert_eq!(
            tree_digest(&work.path().join("engine")).unwrap(),
            "221447e452024026f2adb9fce280fe91f6ec01199e6fbd40d65a33620d676143"
        );
    }
    #[cfg(unix)]
    #[test]
    fn folder_engines_detect_any_change_and_escaping_links() {
        use std::os::unix::fs::PermissionsExt;
        let work = tempfile::tempdir().unwrap();
        fixture_tree(work.path());
        let manifest = |tree_sha: &str| {
            serde_json::to_vec(&serde_json::json!([{
                "id":"ios-usb", "file":"engine/sub/b.bin", "version":"fixture",
                "sha256":enigm_scan_core::hex(&Sha256::digest(b"beta")),
                "tree":"engine", "tree_sha256":tree_sha
            }]))
            .unwrap()
        };
        let good = tree_digest(&work.path().join("engine")).unwrap();
        let catalog = Catalog::new(work.path().to_owned(), &manifest(&good)).unwrap();
        catalog.resolve("ios-usb").unwrap();
        // A changed library, an added file and a link out of the folder all fail.
        std::fs::write(work.path().join("engine/Z.so"), b"changed").unwrap();
        assert_eq!(
            catalog.resolve("ios-usb").unwrap_err(),
            "engine_integrity_failed"
        );
        std::fs::write(work.path().join("engine/Z.so"), b"Z").unwrap();
        catalog.resolve("ios-usb").unwrap();
        std::fs::write(work.path().join("engine/extra.so"), b"x").unwrap();
        std::fs::set_permissions(
            work.path().join("engine/extra.so"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert_eq!(
            catalog.resolve("ios-usb").unwrap_err(),
            "engine_integrity_failed"
        );
        std::fs::remove_file(work.path().join("engine/extra.so")).unwrap();
        std::os::unix::fs::symlink("../../outside", work.path().join("engine/sub/out")).unwrap();
        assert_eq!(
            catalog.resolve("ios-usb").unwrap_err(),
            "engine_integrity_failed"
        );
        std::fs::remove_file(work.path().join("engine/sub/out")).unwrap();
        // Writable by others is refused like single-file engines.
        std::fs::set_permissions(
            work.path().join("engine/a.txt"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        assert_eq!(
            catalog.resolve("ios-usb").unwrap_err(),
            "engine_permissions_invalid"
        );
    }
    #[test]
    fn folder_engine_paths_stay_inside_their_folder() {
        for (file, tree) in [
            ("engine/../adb", "engine"),
            ("other/adb", "engine"),
            ("engine/", "engine"),
            ("engine/adb", "../engine"),
            ("engine/adb", "en/gine"),
        ] {
            let manifest = serde_json::to_vec(&serde_json::json!([{
                "id":"ios-usb", "file":file, "version":"1", "sha256":"a".repeat(64),
                "tree":tree, "tree_sha256":"b".repeat(64)
            }]))
            .unwrap();
            assert!(
                Catalog::new(PathBuf::from("/tmp"), &manifest).is_err(),
                "{file} {tree}"
            );
        }
        // A nested path is only valid together with its folder digest.
        let manifest = br#"[{"id":"ios-usb","file":"engine/adb","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"1"}]"#;
        assert!(Catalog::new(PathBuf::from("/tmp"), manifest).is_err());
    }
    #[test]
    fn rejects_support_library_path_escapes() {
        let manifest = serde_json::to_vec(&serde_json::json!([{
            "id":"adb", "file":"adb", "version":"fixture", "sha256":"a".repeat(64),
            "support":[{"file":"../outside.dll", "sha256":"b".repeat(64)}]
        }]))
        .unwrap();
        assert!(Catalog::new(PathBuf::from("/tmp"), &manifest).is_err());
    }
    #[test]
    fn disallows_catalog_traversal() {
        assert!(Catalog::new(
            PathBuf::from("/tmp"),
            br#"[{"id":"adb","file":"../adb","sha256":"a","version":"1"}]"#
        )
        .is_err())
    }
}
