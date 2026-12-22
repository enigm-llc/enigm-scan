//! Signs that someone tampered with an Android phone, read over USB without
//! root, from how spyware has worked:
//!
//! - **Hidden apps.** Predator hid apps by changing the list of installed
//!   apps the system gives out, but not the system's own records; an app in
//!   the records and missing from the list is hidden (Cisco Talos 2023).
//! - **Root's files in the temporary folder of USB debugging.** Only the
//!   debugging shell writes in `/data/local/tmp`; Predator's loader worked as
//!   root in `/data/local/tmp/wd`, and Cellebrite's unlocking tool was copied
//!   there (Talos 2023, Amnesty International 2024).
//! - **A modified system image.** Triada was built into the firmware of
//!   counterfeit phones as `/system/framework/arm64/binder.so`, a library
//!   where Android keeps none (Kaspersky 2025); root backdoors such as
//!   Hacking Team's installed programs that run with root's rights for any
//!   user (setuid), which Android has not used since 4.3.
//! - **Protections turned off by hand.** Before installing NoviSpy, the
//!   police turned Google Play Protect off over USB and allowed the app's
//!   restricted settings to enable its accessibility service; Morpheus turns
//!   security apps off (Amnesty International 2024, Osservatorio Nessuno 2026).
use crate::{
    android::Inventory,
    model::{bounded, Finding, Report},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The fixed, read-only command: Play Protect's settings, disabled apps,
/// the temporary folder of USB debugging, the system's framework folders
/// and programs that run with their owner's rights.
pub const COMMAND: &str = concat!(
    "for k in package_verifier_enable package_verifier_user_consent upload_apk_enable verifier_verify_adb_installs; ",
    "do echo \"$k=$(settings get global $k)\"; done; ",
    "echo '#disabled'; pm list packages -d 2>/dev/null; ",
    "echo '#root'; find /data/local/tmp -user 0 2>/dev/null | head -n 200; ",
    "echo '#tmp'; ls -lanR /data/local/tmp 2>/dev/null | head -n 400; ",
    "echo '#framework'; ls /system/framework/arm /system/framework/arm64 2>/dev/null | head -n 400; ",
    "echo '#setuid'; find /system /system_ext /vendor /product /odm -xdev -type f ",
    "\\( -perm -4000 -o -perm -2000 \\) 2>/dev/null | head -n 50; true"
);
/// The operation behind Android's restricted settings (Android 13 and later).
pub const RESTRICTED_SETTINGS: &str = "ACCESS_RESTRICTED_SETTINGS";

/// One entry of the temporary folder of USB debugging.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempEntry {
    pub path: String,
    pub uid: u32,
    pub directory: bool,
}
/// What the command found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hardening {
    pub verifier: BTreeMap<String, String>,
    pub disabled: Vec<String>,
    pub temp: Vec<TempEntry>,
    pub framework_libraries: Vec<String>,
    pub setuid: Vec<String>,
}

pub fn parse_hardening(text: &str) -> Hardening {
    let mut out = Hardening::default();
    let mut section = "";
    let mut folder = String::from("/data/local/tmp");
    for line in text.lines().take(2000) {
        let line = line.trim_end();
        if let Some(name) = line.strip_prefix('#') {
            section = match name {
                "disabled" => "disabled",
                "root" => "root",
                "tmp" => "tmp",
                "framework" => "framework",
                "setuid" => "setuid",
                _ => section,
            };
            continue;
        }
        match section {
            "" => out.verifier_line(line),
            "disabled" => out.disabled_line(line),
            "root" => out.root_line(line),
            "tmp" => out.temp_line(line, &mut folder),
            "framework" => out.framework_line(line),
            "setuid" => out.setuid_line(line),
            _ => {}
        }
    }
    out
}
impl Hardening {
    /// `key=value` from `settings get global`; `null` means the default.
    fn verifier_line(&mut self, line: &str) {
        let Some((key, value)) = line.split_once('=') else {
            return;
        };
        let value = value.trim();
        if key.chars().all(|c| c.is_ascii_lowercase() || c == '_')
            && value != "null"
            && value.len() <= 16
        {
            self.verifier.insert(key.to_string(), value.to_string());
        }
    }
    /// `package:<id>` from `pm list packages -d`.
    fn disabled_line(&mut self, line: &str) {
        if let Some(id) = line
            .trim()
            .strip_prefix("package:")
            .filter(|id| package_id(id))
        {
            self.disabled.push(id.to_string());
        }
    }
    /// A path of root's in the temporary folder. They are listed first, on
    /// their own: the full listing is cut after 400 lines, which anyone who
    /// can write there could fill.
    fn root_line(&mut self, line: &str) {
        let path = line.trim_end();
        if path.starts_with("/data/local/tmp/") && self.temp.len() < 200 {
            self.temp.push(TempEntry {
                path: bounded(path, 500),
                uid: 0,
                // Whatever is under it is in it: only a folder has any.
                directory: true,
            });
        }
    }
    /// `ls -lanR`: a `/folder:` line before each folder's entries.
    fn temp_line(&mut self, line: &str, folder: &mut String) {
        if let Some(dir) = line
            .strip_suffix(':')
            .filter(|d| d.starts_with("/data/local/tmp"))
        {
            *folder = bounded(dir.trim_end_matches('/'), 400);
            return;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 || !(10..=11).contains(&fields[0].len()) {
            return;
        }
        let name = fields[7..].join(" ");
        let name = name.split(" -> ").next().unwrap_or(&name);
        let Ok(uid) = fields[2].parse::<u32>() else {
            return;
        };
        let path = bounded(&format!("{folder}/{name}"), 500);
        if name != "."
            && name != ".."
            && !name.is_empty()
            && self.temp.len() < 600
            && !(uid == 0 && self.temp.iter().any(|e| e.uid == 0 && e.path == path))
        {
            self.temp.push(TempEntry {
                path,
                uid,
                directory: fields[0].starts_with('d'),
            });
        }
    }
    /// A file name in `/system/framework/<arch>`.
    fn framework_line(&mut self, line: &str) {
        let name = line.trim();
        if name.ends_with(".so") && !name.contains('/') && self.framework_libraries.len() < 50 {
            self.framework_libraries.push(bounded(name, 200));
        }
    }
    /// A path printed by `find -perm -4000 -o -perm -2000`.
    fn setuid_line(&mut self, line: &str) {
        let path = line.trim();
        if path.starts_with('/') && self.setuid.len() < 50 {
            self.setuid.push(bounded(path, 400));
        }
    }
}
fn package_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'_')
}

/// The apps the system's own records list (`dumpsys package packages`),
/// with whether each is installed for the phone's main user and where its
/// code is: `Package [id]`, `codePath=` and `User 0: … installed=true` lines.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Recorded {
    pub id: String,
    pub installed: Option<bool>,
    pub hidden: Option<bool>,
    pub code_path: Option<String>,
    /// Archived by Android 15 and later: the app's code was removed to save
    /// space and only its record and icon remain until it is restored.
    #[serde(default)]
    pub archived: bool,
    /// An instant app (Google Play Instant): it runs without being
    /// installed, and the list of installed apps leaves it out.
    #[serde(default)]
    pub instant: bool,
    /// `firstInstallTime`, in the phone's local time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_install: Option<String>,
}
pub fn parse_recorded(text: &str) -> Vec<Recorded> {
    let mut out: Vec<Recorded> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Package [") {
            if out.len() >= 5000 {
                break;
            }
            if let Some(id) = rest.split(']').next().filter(|id| package_id(id)) {
                out.push(Recorded {
                    id: id.to_string(),
                    ..Recorded::default()
                });
            }
            continue;
        }
        let Some(last) = out.last_mut() else { continue };
        if let Some(state) = trimmed.split("archiveState=").nth(1) {
            last.archived |= !state.starts_with("null");
        }
        if let Some(time) = trimmed.strip_prefix("firstInstallTime=") {
            last.first_install
                .get_or_insert_with(|| bounded(time.trim(), 40));
        }
        if let Some(path) = trimmed.strip_prefix("codePath=") {
            last.code_path.get_or_insert_with(|| bounded(path, 300));
        } else if let Some(state) = trimmed.strip_prefix("User 0:") {
            let flag = |key: &str| {
                state
                    .split_whitespace()
                    .find_map(|w| w.strip_prefix(key))
                    .map(|v| v == "true")
            };
            last.installed = last.installed.or(flag("installed="));
            last.hidden = last.hidden.or(flag("hidden="));
            last.instant |= flag("instant=") == Some(true);
        }
    }
    out
}

/// Packages whose restricted settings were allowed, from
/// `dumpsys appops --op ACCESS_RESTRICTED_SETTINGS`: under each
/// `Package <id>:` line, `ACCESS_RESTRICTED_SETTINGS (allow …):`.
pub fn parse_restricted_allowed(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut package: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(id) = trimmed
            .strip_prefix("Package ")
            .and_then(|r| r.strip_suffix(':'))
        {
            package = package_id(id).then(|| id.to_string());
        } else if let Some(mode) = trimmed
            .strip_prefix(RESTRICTED_SETTINGS)
            .and_then(|r| r.trim_start().strip_prefix('('))
        {
            let allowed = mode.split([' ', ')', '/']).next() == Some("allow");
            if let Some(id) = package.as_ref().filter(|_| allowed) {
                if !out.contains(id) && out.len() < 500 {
                    out.push(id.clone());
                }
            }
        }
    }
    out
}

/// Security apps that malware turns off when it can.
const SECURITY_APPS: &[&str] = &[
    "com.avast.android.mobilesecurity",
    "com.antivirus",
    "com.bitdefender.security",
    "com.drweb",
    "com.eset.ems2.gp",
    "com.kms.free",
    "com.kaspersky.security.cloud",
    "com.lookout",
    "com.wsandroid.suite",
    "com.symantec.mobilesecurity",
    "com.sophos.smsec",
    "com.trendmicro.tmmspersonal",
    "org.malwarebytes.antimalware",
    "com.avira.android",
];

/// Whether the phone is rooted or a debuggable build: then root's files and
/// tools are the owner's business, reported in the system-integrity finding.
pub fn rooted(inventory: &Inventory) -> bool {
    let prop = |key: &str| inventory.properties.get(key).map(String::as_str);
    !inventory.su_paths.is_empty()
        || !crate::android_processes::rooting_facts(&inventory.processes).is_empty()
        || prop("ro.debuggable") == Some("1")
        || prop("ro.secure") == Some("0")
        || inventory.selinux.as_deref() == Some("Permissive")
}

/// Whether Google Play Protect was turned off, as NoviSpy's installers did
/// before installing it; for an app installed over USB, also its check of
/// those installs, a setting developers turn off for their own work.
pub fn protection_off(inventory: &Inventory, over_usb: bool) -> bool {
    let setting = |key: &str| inventory.hardening.verifier.get(key).map(String::as_str);
    setting("package_verifier_enable") == Some("0")
        || setting("package_verifier_user_consent") == Some("-1")
        || (over_usb && setting("verifier_verify_adb_installs") == Some("0"))
}

/// Facts for the system-integrity finding.
pub fn integrity_facts(inventory: &Inventory) -> Vec<String> {
    let mut facts = Vec::new();
    let h = &inventory.hardening;
    if !h.framework_libraries.is_empty() {
        facts.push(format!(
            "the system image holds native libraries in its framework folders, where Android keeps none ({}), as in firmware built with the Triada backdoor",
            h.framework_libraries.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if !h.setuid.is_empty() {
        facts.push(format!(
            "programs on the system partitions run with their owner's rights for anyone (setuid), which Android has not used since version 4.3: {}",
            h.setuid.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if rooted(inventory) {
        let root_files: Vec<&str> = privileged_temp(inventory);
        if !root_files.is_empty() {
            facts.push(format!(
                "root left files in the temporary folder of USB debugging: {}",
                root_files
                    .into_iter()
                    .take(5)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    facts
}
/// Entries of the temporary folder owned by root (0), where only the
/// debugging shell (2000) writes, with their folders reported once. Files of
/// other system users are left alone: phone makers' own tools write there.
fn privileged_temp(inventory: &Inventory) -> Vec<&str> {
    let foreign: Vec<&TempEntry> = inventory
        .hardening
        .temp
        .iter()
        .filter(|e| e.uid == 0)
        .collect();
    foreign
        .iter()
        .filter(|e| {
            // A foreign file inside a foreign folder says nothing more.
            !foreign
                .iter()
                .any(|f| f.directory && e.path.starts_with(&format!("{}/", f.path)))
        })
        .map(|e| e.path.as_str())
        .collect()
}

pub fn analyze(inventory: &Inventory, report: &mut Report) {
    if inventory.hardening_status.is_empty() {
        return;
    }
    let mut signs = 0usize;
    let compared = inventory.packages_status == "completed" && !inventory.recorded.is_empty();
    if compared {
        signs += hidden_apps(inventory, report);
    }
    if !rooted(inventory) {
        signs += root_files(inventory, report);
    }
    signs += protection(inventory, report);
    let h = &inventory.hardening;
    if !compared {
        report.check(
            "android_hidden_apps",
            "skipped",
            "The list of installed apps or the system's own records could not be read, so hidden apps were not looked for.",
        );
    }
    report.check(
        "android_system_tampering",
        "completed",
        &format!(
            "{} apps in the system's records compared with the list of installed apps; the temporary folder of USB debugging ({} entries), the framework folders and the system partitions checked for programs that should not be there; Play Protect's settings and {} disabled apps checked. {signs} sign(s) of tampering.",
            if compared { inventory.recorded.len() } else { 0 },
            h.temp.len(),
            h.disabled.len()
        ),
    );
}
fn room(report: &Report) -> bool {
    report.findings.len() < 500
}
/// Whether a record of the system is an app the list of installed apps
/// rightly leaves out: not installed for the main user, hidden by a device
/// administrator, an instant app, a shared library (`name_123`) or part of a system module.
fn rightly_unlisted(record: &Recorded) -> bool {
    let static_library = record
        .id
        .rsplit_once('_')
        .is_some_and(|(_, v)| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()));
    let in_apex = record
        .code_path
        .as_deref()
        .is_some_and(|p| p.starts_with("/apex/"));
    // An app with no code on the phone cannot run, whatever its record says.
    let no_code = record
        .code_path
        .as_deref()
        .is_none_or(|p| p.is_empty() || p == "null");
    record.installed != Some(true)
        || record.hidden == Some(true)
        || record.archived
        || record.instant
        || no_code
        || static_library
        || in_apex
}
/// Apps in the system's records that the list of installed apps leaves out.
/// More apps missing from the list than spyware hiding itself leaves: the
/// list the phone gave was cut short, and nothing can be judged from it.
const HIDDEN_AT_MOST: usize = 3;
fn hidden_apps(inventory: &Inventory, report: &mut Report) -> usize {
    let listed: BTreeSet<&str> = inventory.packages.iter().map(|p| p.id.as_str()).collect();
    let missing: Vec<&Recorded> = inventory
        .recorded
        .iter()
        .filter(|r| !listed.contains(r.id.as_str()) && !rightly_unlisted(r))
        .collect();
    if missing.len() > HIDDEN_AT_MOST {
        report.check(
            "android_hidden_apps",
            "skipped",
            &format!(
                "{} apps of the system's records were missing from the list of installed apps, more than an app hiding itself leaves: the list looked incomplete, so hidden apps were not judged.",
                missing.len()
            ),
        );
        return 0;
    }
    let mut signs = 0;
    for record in missing {
        if !room(report) {
            break;
        }
        signs += 1;
        let mut item = finding(
            "enigm.behavior.android_hidden_app",
            "android_hidden_app",
            "high",
            "medium",
            &format!(
                "{}: an app installed on the phone is missing from the list of installed apps that Android gives to apps and tools{}",
                record.id,
                record.code_path.as_deref().map(|p| format!(" (its code is in {p})")).unwrap_or_default()
            ),
            "Behavioural detection: no published indicator names this app. Android lists every installed app; spyware that controls the system, such as Predator, removes itself from that list but not from the system's own records.",
        );
        item.subject = Some(format!("app {}", record.id));
        report.findings.push(item);
    }
    signs
}
/// Root's files where only the debugging shell writes, on a phone that is
/// not rooted.
fn root_files(inventory: &Inventory, report: &mut Report) -> usize {
    let files = privileged_temp(inventory);
    if files.is_empty() || !room(report) {
        return 0;
    }
    report.findings.push(finding(
        "enigm.behavior.android_privileged_temp_files",
        "android_root_exploit",
        "high",
        "medium",
        &format!(
            "The temporary folder of USB debugging holds files written by root on a phone that is not rooted: {}",
            files.into_iter().take(10).collect::<Vec<_>>().join(", ")
        ),
        "Behavioural detection: no published indicator names these files. Only the USB debugging shell writes in this folder; Predator's loader worked as root in /data/local/tmp/wd, and forensic unlocking tools copy their programs there.",
    ));
    1
}
/// Protections turned off by hand.
fn protection(inventory: &Inventory, report: &mut Report) -> usize {
    let h = &inventory.hardening;
    let setting = |key: &str| h.verifier.get(key).map(String::as_str);
    let mut off: Vec<String> = Vec::new();
    if setting("package_verifier_enable") == Some("0")
        || setting("package_verifier_user_consent") == Some("-1")
    {
        off.push("Google Play Protect does not check apps".into());
    }
    if setting("verifier_verify_adb_installs") == Some("0") {
        off.push("apps installed from a computer over USB are not checked".into());
    }
    if setting("upload_apk_enable") == Some("0") {
        off.push("unknown apps are not sent to Google for checking".into());
    }
    let disabled: Vec<&str> = h
        .disabled
        .iter()
        .map(String::as_str)
        .filter(|id| {
            SECURITY_APPS
                .iter()
                .any(|s| id == s || id.starts_with(&format!("{s}.")))
        })
        .collect();
    if !disabled.is_empty() {
        off.push(format!(
            "security apps are turned off: {}",
            disabled.join(", ")
        ));
    }
    if off.is_empty() || !room(report) {
        return 0;
    }
    report.findings.push(finding(
        "enigm.heuristic.android_protection_disabled",
        "android_protection_disabled",
        "medium",
        "low",
        &format!("Protection against harmful apps is turned off: {}", off.join("; ")),
        "Review point: some people turn these off themselves. Spyware installed with the phone in hand often starts so: NoviSpy's installers turned Play Protect off over USB, and Morpheus turns security apps off.",
    ));
    1
}

fn finding(
    rule: &str,
    category: &str,
    severity: &str,
    confidence: &str,
    evidence: &str,
    limitation: &str,
) -> Finding {
    let digest = Sha256::digest(format!("{rule}\0{evidence}").as_bytes());
    let detection = rule.starts_with("enigm.behavior.");
    Finding {
        id: format!("android.{}", crate::hex(&digest))[..48].into(),
        category: category.into(),
        source: "https://github.com/enigm-llc/enigm-scan".into(),
        evidence: bounded(evidence, 1800),
        severity: severity.into(),
        confidence: confidence.into(),
        timestamp: None,
        rule: rule.into(),
        rule_version: "1".into(),
        subject: None,
        techniques: Vec::new(),
        limitations: vec![limitation.into()],
        recommendation: if detection {
            "Do not reset the phone yet: preserve the report, keep the phone away from sensitive conversations and contact a qualified incident responder or a support organisation for people targeted by surveillance."
        } else {
            "If you did not turn these off yourself, turn them back on in Settings, check the apps installed recently and ask an expert to review the phone."
        }
        .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cut_short_app_list_is_not_a_crowd_of_hidden_apps() {
        let recorded: Vec<Recorded> = (0..8)
            .map(|i| Recorded {
                id: format!("com.example.app{i}"),
                installed: Some(true),
                hidden: Some(false),
                code_path: Some(format!("/data/app/~~x/com.example.app{i}-1")),
                archived: false,
                instant: false,
                first_install: None,
            })
            .collect();
        let inventory = Inventory {
            packages_status: "completed".into(),
            hardening_status: "completed".into(),
            recorded,
            ..Default::default()
        };
        let mut report = Report::new("android", 1);
        analyze(&inventory, &mut report);
        assert!(!report
            .findings
            .iter()
            .any(|f| f.rule == "enigm.behavior.android_hidden_app"));
        assert!(report
            .checks
            .iter()
            .any(|c| c.id == "android_hidden_apps" && c.status == "skipped"));
    }

    #[test]
    fn archived_and_code_less_records_are_not_hidden_apps() {
        let text = "  Package [com.example.archived] (1a2b3c):\n    codePath=/data/app/~~x==/com.example.archived-1==\n    User 0: ceDataInode=1 installed=true hidden=false suspended=false\n      archiveState=ArchiveState{mActivityInfos=[], mInstallerTitle=Play Store}\n  Package [com.example.gone] (4d5e6f):\n    codePath=null\n    User 0: ceDataInode=2 installed=true hidden=false\n  Package [com.example.kept] (7a8b9c):\n    codePath=/data/app/~~y==/com.example.kept-1==\n    User 0: ceDataInode=3 installed=true hidden=false\n      archiveState=null\n";
        let records = parse_recorded(text);
        assert_eq!(records.len(), 3);
        assert!(records[0].archived && rightly_unlisted(&records[0]));
        assert!(!records[1].archived && rightly_unlisted(&records[1]));
        assert!(!records[2].archived && !rightly_unlisted(&records[2]));
    }
    use crate::android::Package;

    const ORDINARY: &str = "package_verifier_enable=1\npackage_verifier_user_consent=1\nupload_apk_enable=null\nverifier_verify_adb_installs=1\n#disabled\npackage:com.google.android.apps.tachyon\npackage:com.google.android.gms.supervision\npackage:com.google.android.devicelockcontroller\n#tmp\n/data/local/tmp:\ntotal 16\ndrwxrwx--x  3 2000 2000 3452 2026-11-28 10:00 .\ndrwxr-x--x  4 0    0    3452 2026-01-01 00:00 ..\n-rw-rw-rw-  1 2000 2000 1024 2026-11-27 18:00 scrcpy-server.jar\n#framework\n/system/framework/arm64:\nboot.art\nboot.oat\nboot.vdex\nboot-framework.oat\n#setuid\n";

    fn inventory(text: &str, recorded: Vec<Recorded>, packages: Vec<Package>) -> Inventory {
        Inventory {
            hardening: parse_hardening(text),
            hardening_status: "completed".into(),
            recorded,
            packages,
            packages_status: "completed".into(),
            integrity_status: "completed".into(),
            ..Inventory::default()
        }
    }
    fn package(id: &str) -> Package {
        Package {
            id: id.into(),
            ..Package::default()
        }
    }

    #[test]
    fn parses_what_the_phone_says() {
        let h = parse_hardening(ORDINARY);
        assert_eq!(
            h.verifier
                .get("package_verifier_user_consent")
                .map(String::as_str),
            Some("1")
        );
        assert!(!h.verifier.contains_key("upload_apk_enable"));
        assert_eq!(
            h.disabled,
            vec![
                "com.google.android.apps.tachyon",
                "com.google.android.gms.supervision",
                "com.google.android.devicelockcontroller"
            ]
        );
        assert_eq!(
            h.temp,
            vec![TempEntry {
                path: "/data/local/tmp/scrcpy-server.jar".into(),
                uid: 2000,
                directory: false
            }]
        );
        assert!(h.framework_libraries.is_empty() && h.setuid.is_empty());
        let recorded = parse_recorded("Packages:\n  Package [com.whatsapp] (abc):\n    codePath=/data/app/~~x/com.whatsapp-y\n    User 0: ceDataInode=1 installed=true hidden=false suspended=false\n  Package [com.android.work] (def):\n    User 0: ceDataInode=2 installed=false hidden=false\n");
        assert_eq!(
            recorded[0],
            Recorded {
                id: "com.whatsapp".into(),
                installed: Some(true),
                hidden: Some(false),
                code_path: Some("/data/app/~~x/com.whatsapp-y".into()),
                archived: false,
                instant: false,
                first_install: None,
            }
        );
        assert_eq!(recorded[1].installed, Some(false));
        assert_eq!(
            parse_restricted_allowed("Current AppOps Service state:\n  Uid 10233:\n    Package com.evil.spy:\n      ACCESS_RESTRICTED_SETTINGS (allow):\n    Package com.other:\n      ACCESS_RESTRICTED_SETTINGS (deny):\n"),
            vec!["com.evil.spy"]
        );
    }

    #[test]
    fn an_ordinary_phone_gives_no_finding() {
        let recorded = vec![
            Recorded {
                id: "com.whatsapp".into(),
                installed: Some(true),
                ..Recorded::default()
            },
            Recorded {
                id: "com.android.work".into(),
                installed: Some(false),
                ..Recorded::default()
            },
            Recorded {
                id: "com.google.android.trichromelibrary_651510633".into(),
                installed: Some(true),
                ..Recorded::default()
            },
            Recorded {
                id: "com.google.android.adbd".into(),
                installed: Some(true),
                code_path: Some("/apex/com.android.adbd".into()),
                ..Recorded::default()
            },
        ];
        let inv = inventory(ORDINARY, recorded, vec![package("com.whatsapp")]);
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(integrity_facts(&inv).is_empty());
        assert!(report.checks[0].detail.ends_with("0 sign(s) of tampering."));
    }

    #[test]
    fn finds_what_spyware_left_behind() {
        let text = ORDINARY
            .replace("package_verifier_user_consent=1", "package_verifier_user_consent=-1")
            .replace("verifier_verify_adb_installs=1", "verifier_verify_adb_installs=0")
            .replace("#tmp\n", "package:com.bitdefender.security\n#tmp\n")
            .replace(
                "scrcpy-server.jar\n",
                "scrcpy-server.jar\ndrwxrwxrwx  2 0    0    3452 2026-11-27 18:05 wd\n\n/data/local/tmp/wd:\n-rwxrwxrwx  1 0 0 9000 2026-11-27 18:05 pred.so\n",
            )
            .replace("boot.vdex\n", "boot.vdex\nbinder.so\n")
            .replace("#setuid\n", "#setuid\n/system/bin/rilcap\n");
        let recorded = vec![
            Recorded {
                id: "com.whatsapp".into(),
                installed: Some(true),
                ..Recorded::default()
            },
            Recorded {
                id: "com.jnative.pluginshideapp".into(),
                installed: Some(true),
                code_path: Some("/data/app/~~q/com.jnative.pluginshideapp-z".into()),
                ..Recorded::default()
            },
        ];
        let inv = inventory(&text, recorded, vec![package("com.whatsapp")]);
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        let found: Vec<(&str, &str)> = report
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.evidence.as_str()))
            .collect();
        assert_eq!(found, vec![
            ("enigm.behavior.android_hidden_app", "com.jnative.pluginshideapp: an app installed on the phone is missing from the list of installed apps that Android gives to apps and tools (its code is in /data/app/~~q/com.jnative.pluginshideapp-z)"),
            ("enigm.behavior.android_privileged_temp_files", "The temporary folder of USB debugging holds files written by root on a phone that is not rooted: /data/local/tmp/wd"),
            ("enigm.heuristic.android_protection_disabled", "Protection against harmful apps is turned off: Google Play Protect does not check apps; apps installed from a computer over USB are not checked; security apps are turned off: com.bitdefender.security"),
        ]);
        assert_eq!(
            integrity_facts(&inv),
            vec![
                "the system image holds native libraries in its framework folders, where Android keeps none (binder.so), as in firmware built with the Triada backdoor",
                "programs on the system partitions run with their owner's rights for anyone (setuid), which Android has not used since version 4.3: /system/bin/rilcap",
            ]
        );
    }

    #[test]
    fn root_files_on_a_rooted_phone_are_the_owners_business() {
        let text = ORDINARY.replace(
            "scrcpy-server.jar\n",
            "scrcpy-server.jar\n-rwxr-xr-x  1 0 0 9000 2026-11-27 18:05 frida-server\n",
        );
        let mut inv = inventory(&text, vec![], vec![]);
        inv.su_paths = vec!["/system/xbin/su".into()];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report.findings.is_empty());
        assert_eq!(integrity_facts(&inv), vec!["root left files in the temporary folder of USB debugging: /data/local/tmp/frida-server"]);
    }

    #[test]
    fn hostile_output_is_read_within_bounds() {
        let h = parse_hardening(&"#tmp\n-rw 1 x y\n".repeat(5000));
        assert!(h.temp.is_empty());
        assert!(parse_recorded("Package [../../x]\nUser 0: installed=true\n").is_empty());
        assert!(parse_restricted_allowed("ACCESS_RESTRICTED_SETTINGS (allow):\n").is_empty());
    }

    #[test]
    fn instant_apps_and_files_of_system_users_are_not_tampering() {
        // A Google Play Instant app is in the records but not in the list;
        // a phone maker's tool left a file owned by the system user (1000).
        let text = ORDINARY.replace(
            "scrcpy-server.jar\n",
            "scrcpy-server.jar\n-rw-r--r--  1 1000 1000 120 2026-11-27 18:05 factory_check.log\n",
        );
        let records = parse_recorded("  Package [com.example.instant] (1a2b3c):\n    codePath=/data/app/~~x==/com.example.instant-1==\n    User 0: ceDataInode=1 installed=true hidden=false suspended=false instant=true\n");
        assert!(records[0].instant && rightly_unlisted(&records[0]));
        let inv = inventory(&text, records, vec![package("com.whatsapp")]);
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}
