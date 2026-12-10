//! Signs of a compromised Android system in the processes running during
//! the scan (`ps -A`, read without root) and in the identities apps run
//! with. They follow from how Android isolates apps, not from published
//! indicators, so they also apply to spyware nobody has described:
//!
//! - an app's sandbox (its SELinux domain) never runs as root: a root
//!   process inside one is the trace of a root exploit;
//! - system processes run programs from the system's read-only partitions,
//!   never from storage anyone can write (implants such as Predator's ran
//!   from `/data/local/tmp`);
//! - only apps signed with the phone maker's key can run with the identity
//!   of Android's own system (a user ID under 10000); such keys have leaked
//!   and signed malware;
//! - every app process runs with the user ID of an installed app: one whose
//!   ID belongs to no app in the list nor in the system's records belongs to
//!   an app hidden from both (Predator hid its apps from the list).
use crate::model::{bounded, Finding, Report};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const MAX_PROCESSES: usize = 5_000;

/// One line of `ps -A -o LABEL,USER,PID,PPID,NAME`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningProcess {
    /// SELinux context, such as `u:r:untrusted_app:s0:c181,c257,c512,c768`.
    pub label: String,
    pub user: String,
    pub pid: u32,
    pub ppid: u32,
    /// The process's name (its first argument): a path for programs, the
    /// package for apps.
    pub name: String,
}
impl RunningProcess {
    /// The SELinux domain: `untrusted_app` in `u:r:untrusted_app:s0:c1`.
    pub fn domain(&self) -> &str {
        self.label.split(':').nth(2).unwrap_or("")
    }
}

/// The fixed command, read only: no root, nothing written.
pub const COMMAND: &str = "ps -A -o LABEL,USER,PID,PPID,NAME 2>/dev/null; true";

pub fn parse_processes(text: &str) -> Vec<RunningProcess> {
    let mut lines = text.lines();
    if !lines
        .by_ref()
        .any(|l| l.split_whitespace().next() == Some("LABEL"))
    {
        return Vec::new();
    }
    lines
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let label = fields.next()?;
            let user = fields.next()?;
            let pid = fields.next()?.parse().ok()?;
            let ppid = fields.next()?.parse().ok()?;
            let name = fields.collect::<Vec<_>>().join(" ");
            (label.starts_with("u:") && !name.is_empty()).then(|| RunningProcess {
                label: bounded(label, 200),
                user: bounded(user, 64),
                pid,
                ppid,
                name: bounded(&name, 512),
            })
        })
        .take(MAX_PROCESSES)
        .collect()
}

/// The sandboxes of apps, the system's own apps included: nothing in them
/// runs as root, and what an app runs from its own folders is its business
/// (`runas_app` is an app's identity taken by a developer's debugger).
/// Android adds a version (`untrusted_app_32`, `sdk_sandbox_34`) or `_all`,
/// `_audit` or `_next` to some of them; a
/// phone maker's own domain that merely starts with the same word is not an
/// app's.
fn app_domain(domain: &str) -> bool {
    [
        "untrusted_app",
        "isolated_app",
        "isolated_compute_app",
        "ephemeral_app",
        "sdk_sandbox",
        "platform_app",
        "priv_app",
        "gmscore_app",
        "system_app",
        "radio",
        "bluetooth",
        "nfc",
        "network_stack",
        "mediaprovider",
        "mediaprovider_app",
        "permissioncontroller_app",
        "secure_element",
        "runas_app",
    ]
    .iter()
    .any(|d| {
        domain == *d
            || domain
                .strip_prefix(d)
                .and_then(|r| r.strip_prefix('_'))
                .is_some_and(|v| {
                    ["all", "audit", "next"].contains(&v)
                        || (!v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()))
                })
    })
}
/// The user ID of a process of an ordinary app of the phone's main user:
/// `u0_a291` is 10291. Other users, isolated processes (`u0_i…`) and the SDK
/// sandbox are left out.
fn app_uid(user: &str) -> Option<u32> {
    let n: u32 = user.strip_prefix("u0_a")?.parse().ok()?;
    (n < 10_000).then_some(10_000 + n)
}
/// App domains whose processes belong to an installed app. Isolated and SDK
/// sandbox processes and instant apps run without one in the list.
fn listed_app_domain(domain: &str) -> bool {
    app_domain(domain)
        && ![
            "isolated_app",
            "isolated_compute_app",
            "ephemeral_app",
            "sdk_sandbox",
        ]
        .iter()
        .any(|d| domain.starts_with(d))
}
/// The domains of rooting tools (Magisk, KernelSU, APatch) and of `su`.
fn root_domain(domain: &str) -> bool {
    ["magisk", "su", "ksu", "apatch"].contains(&domain)
}
/// Where the program a process runs lies, when it is a place where others
/// write and the system keeps no programs. Other folders of the data
/// partition are left alone: phone makers use some of them.
fn writable(path: &str) -> Option<&'static str> {
    if path.starts_with("/data/local/tmp/") {
        Some("the temporary folder of USB debugging")
    } else if ["/sdcard/", "/storage/", "/data/media/", "/mnt/sdcard/"]
        .iter()
        .any(|p| path.starts_with(p))
    {
        Some("shared storage, which apps can write")
    } else if ["/data/data/", "/data/user/", "/data/user_de/"]
        .iter()
        .any(|p| path.starts_with(p))
    {
        Some("an app's private folder")
    } else {
        None
    }
}
/// Installed apps' code and rooting tools' modules: judged elsewhere.
fn judged_elsewhere(path: &str) -> bool {
    path.starts_with("/data/app/") || path.starts_with("/data/adb/")
}

/// Facts for the system-integrity finding: rooting tools that were running.
pub fn rooting_facts(processes: &[RunningProcess]) -> Vec<String> {
    let tools: BTreeSet<String> = processes
        .iter()
        .filter(|p| root_domain(p.domain()) || p.name.starts_with("/data/adb/"))
        .map(|p| p.name.rsplit('/').next().unwrap_or(&p.name).to_string())
        .take(5)
        .collect();
    if tools.is_empty() {
        return Vec::new();
    }
    vec![format!(
        "a superuser (root) service was running: {}",
        tools.into_iter().collect::<Vec<_>>().join(", ")
    )]
}

/// Adds the findings and the check of the running processes and of the
/// identities apps run with.
pub fn analyze(inventory: &crate::android::Inventory, report: &mut Report) {
    let processes = &inventory.processes;
    let mut signs = 0usize;
    let room = |report: &Report| report.findings.len() < 500;
    for process in processes {
        if !room(report) {
            break;
        }
        let domain = process.domain();
        let item = if process.user == "root" && app_domain(domain) {
            finding(
                "enigm.behavior.android_root_in_app_sandbox",
                "android_root_exploit",
                "high",
                "medium",
                &format!(
                    "{}: a process ran as root, the system administrator, inside an app's sandbox ({domain}), which Android never allows",
                    process.name
                ),
                "Behavioural detection: no published indicator names this process. Apps never run as root; a process that does inside an app's sandbox has escaped it through a flaw in Android, as root exploits do.",
            )
        } else if let Some(what) = process
            .name
            .starts_with('/')
            .then(|| writable(&process.name))
            .flatten()
            .filter(|_| !judged_elsewhere(&process.name))
        {
            if app_domain(domain) || root_domain(domain) {
                // An app's own programs, or a rooting tool (in the
                // system-integrity finding).
                continue;
            }
            if domain == "shell" {
                finding(
                    "enigm.heuristic.android_program_from_usb_debugging",
                    "android_usb_debugging_program",
                    "medium",
                    "low",
                    &format!(
                        "{}: a program copied to the phone was running with the access of USB debugging, from {what}",
                        process.name
                    ),
                    "Review point: developers and some tools run programs this way from a computer. Someone with access to the phone can do it too, to watch it or to give an app more permissions.",
                )
            } else {
                finding(
                    "enigm.behavior.android_system_process_from_writable_storage",
                    "android_root_exploit",
                    "high",
                    "medium",
                    &format!(
                        "{}: a system process ({domain}, user {}) ran a program from {what}, where Android keeps no system code",
                        process.name, process.user
                    ),
                    "Behavioural detection: no published indicator names this program. Android's own programs run from its read-only partitions; implants planted through root exploits, such as Predator's, ran from writable folders like this one.",
                )
            }
        } else {
            continue;
        };
        signs += 1;
        let mut item = item;
        item.subject = Some(bounded(&format!("process {}", process.name), 300));
        report.findings.push(item);
    }
    signs += unlisted_app_processes(inventory, report);
    // The system's identity outside the system.
    let mut examined = 0;
    for package in inventory.packages.iter().take(crate::android::MAX_PACKAGES) {
        if package.system || inventory.enigm_app(&package.id) {
            continue;
        }
        examined += 1;
        let Some(uid) = package.uid.filter(|u| *u < 10_000) else {
            continue;
        };
        if !room(report) {
            break;
        }
        signs += 1;
        let mut item = finding(
            "enigm.heuristic.android_app_with_system_identity",
            "android_system_identity",
            "medium",
            "low",
            &format!(
                "{}: an app installed outside the system runs with the identity of Android's own system (user ID {uid})",
                package.id
            ),
            "Review point: only apps signed with the phone maker's own key can do this. Some makers install their apps this way; such keys have also leaked and signed malware that then controls the phone.",
        );
        item.subject = Some(format!("app {}", package.id));
        report.findings.push(item);
    }
    match inventory.processes_status.as_str() {
        "completed" => report.check(
            "android_running_processes",
            "completed",
            &format!(
                "{} running processes checked for root inside an app's sandbox, programs run from writable storage and superuser services; {examined} apps installed outside the system checked for the identity of Android's own system. {signs} sign(s) of a compromised system.",
                processes.len()
            ),
        ),
        "" => {}
        _ => report.check(
            "android_running_processes",
            "skipped",
            "The phone did not list its running processes, so they were not checked.",
        ),
    }
}

/// App processes whose user ID belongs to no installed app: an app hidden
/// from the list of installed apps and from the system's records. Apps in
/// the records but missing from the list are the hidden-app check's; a
/// process name is the app's choice, so only those may be skipped by name.
fn unlisted_app_processes(inventory: &crate::android::Inventory, report: &mut Report) -> usize {
    // Only with every app's user ID: a list without them cannot be compared.
    if inventory.packages_status != "completed"
        || inventory.packages.is_empty()
        || inventory.packages.iter().any(|p| p.uid.is_none())
    {
        return 0;
    }
    let uids: BTreeSet<u32> = inventory.packages.iter().filter_map(|p| p.uid).collect();
    let listed: BTreeSet<&str> = inventory.packages.iter().map(|p| p.id.as_str()).collect();
    let recorded_only: BTreeSet<&str> = inventory
        .recorded
        .iter()
        .map(|r| r.id.as_str())
        .filter(|id| !listed.contains(id))
        .collect();
    let mut seen = BTreeSet::new();
    let mut signs = 0;
    for process in &inventory.processes {
        let Some(uid) = app_uid(&process.user) else {
            continue;
        };
        let package = process.name.split(':').next().unwrap_or("");
        if uids.contains(&uid)
            || !listed_app_domain(process.domain())
            || recorded_only.contains(package)
            || !seen.insert(uid)
        {
            continue;
        }
        if report.findings.len() >= 500 {
            break;
        }
        signs += 1;
        let mut item = finding(
            "enigm.behavior.android_unlisted_app_process",
            "android_hidden_app",
            "high",
            "medium",
            &format!(
                "{}: an app process ran with user ID {uid} ({}, {}), which belongs to no app in the list of installed apps nor in the system's records",
                process.name,
                process.user,
                process.domain()
            ),
            "Behavioural detection: no published indicator names this process. Every app process runs with the user ID of an installed app; one that belongs to none comes from an app hidden from both lists, as Predator hid its apps. An app installed or removed while the scan ran can also cause it once.",
        );
        item.subject = Some(bounded(&format!("process {}", process.name), 300));
        report.findings.push(item);
    }
    signs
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
            "If you do not recognise it, ask an expert to review the phone before you keep using it for sensitive communication."
        }
        .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android::{Inventory, Package};

    /// The shape of `ps -A -o LABEL,USER,PID,PPID,NAME` on Android 14.
    const ORDINARY: &str = "LABEL                          USER           PID  PPID NAME
u:r:init:s0                    root             1     0 init
u:r:kernel:s0                  root             2     0 [kthreadd]
u:r:ueventd:s0                 root           312     1 ueventd
u:r:logd:s0                    logd           498     1 /system/bin/logd
u:r:vold:s0                    root           530     1 /system/bin/vold
u:r:hal_health_default:s0      system         700     1 /vendor/bin/hw/android.hardware.health-service.example
u:r:zygote:s0                  root           820     1 zygote64
u:r:system_server:s0           system        1450   820 system_server
u:r:adbd:s0                    shell         1600     1 /apex/com.android.adbd/bin/adbd --root_seclabel=u:r:su:s0
u:r:platform_app:s0:c512,c768  u0_a170       1890   820 com.android.systemui
u:r:priv_app:s0:c512,c768      u0_a120       2010   820 com.google.android.gms.persistent
u:r:untrusted_app:s0:c181,c257,c512,c768 u0_a181 5512 820 com.whatsapp
u:r:untrusted_app_27:s0:c90,c256,c512,c768 u0_a90 5600 5512 /data/data/com.termux/files/usr/bin/bash
u:r:isolated_app:s0:c512,c768  u0_i12        6001   900 com.android.chrome:sandboxed_process0:org.chromium.content.app.SandboxedProcessService0:0
u:r:shell:s0                   shell         7001  1600 sh -c ps -A -o LABEL,USER,PID,PPID,NAME
u:r:shell:s0                   shell         7002  7001 ps
";

    fn inventory(ps: &str, packages: Vec<Package>) -> Inventory {
        Inventory {
            processes: parse_processes(ps),
            processes_status: "completed".into(),
            packages,
            ..Inventory::default()
        }
    }

    #[test]
    fn parses_the_process_list_and_its_domains() {
        let list = parse_processes(ORDINARY);
        assert_eq!(list.len(), 16);
        assert_eq!(list[0].domain(), "init");
        assert_eq!(list[11].name, "com.whatsapp");
        assert_eq!(list[11].domain(), "untrusted_app");
        assert_eq!(list[11].user, "u0_a181");
        assert_eq!(
            list[8].name,
            "/apex/com.android.adbd/bin/adbd --root_seclabel=u:r:su:s0"
        );
        assert!(parse_processes("garbage\nu:r:x:s0 root 1\n").is_empty());
        assert!(
            app_domain("untrusted_app_27")
                && app_domain("untrusted_app_all")
                && app_domain("sdk_sandbox_next")
                && app_domain("isolated_app")
                && app_domain("runas_app")
                && !app_domain("untrusted_apple")
        );
        // Phone makers' own domains that start like an app's are not apps.
        assert!(
            !app_domain("nfc_hal")
                && !app_domain("radio_daemon")
                && !app_domain("system_app_service")
        );
    }

    #[test]
    fn an_app_process_of_no_installed_app_is_a_hidden_app() {
        let app = |id: &str, uid: u32| Package {
            id: id.into(),
            uid: Some(uid),
            ..Package::default()
        };
        let listed = || {
            vec![
                app("com.android.systemui", 10170),
                app("com.google.android.gms", 10120),
                app("com.whatsapp", 10181),
                app("com.termux", 10090),
                app("com.android.chrome", 10150),
            ]
        };
        let extra = "u:r:untrusted_app:s0:c135,c257,c512,c768 u0_a391 9100 820 com.hidden.agent
u:r:untrusted_app:s0:c135,c257,c512,c768 u0_a391 9101 820 com.hidden.agent:remote
u:r:ephemeral_app:s0:c512,c768 u0_a400 9200 820 com.instant.game
u:r:sdk_sandbox_next:s0:c512,c768 u0_a401 9300 820 com.whatsapp_sdk_sandbox
u:r:untrusted_app:s0:c512,c768 u10_a55 9400 820 com.work.profile.app
u:r:untrusted_app:s0:c512,c768 u0_a402 9500 820 com.recorded.only
u:r:untrusted_app:s0:c512,c768 u0_a403 9600 820 com.whatsapp:svc
";
        let mut inv = inventory(&format!("{ORDINARY}{extra}"), listed());
        inv.packages_status = "completed".into();
        inv.recorded = ["com.recorded.only", "com.whatsapp"]
            .iter()
            .map(|id| crate::android_integrity::Recorded {
                id: (*id).into(),
                ..Default::default()
            })
            .collect();
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        let rules: Vec<_> = report
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.evidence.as_str()))
            .collect();
        // Once per user ID; instant apps, the SDK sandbox, other users and
        // apps the records hold but the list misses are left out. A process
        // that borrows the name of a listed app is still caught.
        assert_eq!(
            rules,
            vec![
                (
                    "enigm.behavior.android_unlisted_app_process",
                    "com.hidden.agent: an app process ran with user ID 10391 (u0_a391, untrusted_app), which belongs to no app in the list of installed apps nor in the system's records"
                ),
                (
                    "enigm.behavior.android_unlisted_app_process",
                    "com.whatsapp:svc: an app process ran with user ID 10403 (u0_a403, untrusted_app), which belongs to no app in the list of installed apps nor in the system's records"
                ),
            ]
        );
        // Without a package list, nothing can be compared.
        let mut unread = inventory(&format!("{ORDINARY}{extra}"), Vec::new());
        unread.packages_status = "failed".into();
        let mut report = Report::new("android", 1);
        analyze(&unread, &mut report);
        assert!(report.findings.is_empty());
        assert_eq!(app_uid("u0_a391"), Some(10391));
        assert_eq!(app_uid("u0_i12"), None);
        assert_eq!(app_uid("u10_a55"), None);
        assert_eq!(app_uid("u0_a99999"), None);
    }

    #[test]
    fn an_ordinary_phone_gives_no_finding() {
        let packages = vec![
            Package {
                id: "com.whatsapp".into(),
                uid: Some(10181),
                ..Package::default()
            },
            Package {
                id: "com.android.phone".into(),
                uid: Some(1001),
                system: true,
                ..Package::default()
            },
        ];
        let mut report = Report::new("android", 1);
        analyze(&inventory(ORDINARY, packages), &mut report);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(rooting_facts(&parse_processes(ORDINARY)).is_empty());
        let check = &report.checks[0];
        assert_eq!(check.id, "android_running_processes");
        assert!(check.detail.starts_with("16 running processes checked"));
        assert!(check.detail.contains("1 apps installed outside the system"));
        assert!(check.detail.ends_with("0 sign(s) of a compromised system."));
    }

    #[test]
    fn detects_what_android_never_allows() {
        let ps = format!(
            "{ORDINARY}u:r:untrusted_app:s0:c200,c257,c512,c768 root 8000 5512 com.evil.game
u:r:zygote:s0                  root           8100     1 /data/local/tmp/wd/loader
u:r:vendor_init:s0             root           8200     1 /sdcard/Android/.cache/agent
u:r:shell:s0                   shell          8300  1600 /data/local/tmp/helper
u:r:magisk:s0                  root           8400     1 /data/adb/magisk/magiskd
u:r:su:s0                      root           8500  8400 /data/local/tmp/frida-server
"
        );
        let packages = vec![Package {
            id: "com.russian.signato.renewis".into(),
            uid: Some(1000),
            ..Package::default()
        }];
        let mut report = Report::new("android", 1);
        analyze(&inventory(&ps, packages), &mut report);
        let found: Vec<(&str, &str)> = report
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.evidence.as_str()))
            .collect();
        assert_eq!(
            found,
            vec![
                ("enigm.behavior.android_root_in_app_sandbox", "com.evil.game: a process ran as root, the system administrator, inside an app's sandbox (untrusted_app), which Android never allows"),
                ("enigm.behavior.android_system_process_from_writable_storage", "/data/local/tmp/wd/loader: a system process (zygote, user root) ran a program from the temporary folder of USB debugging, where Android keeps no system code"),
                ("enigm.behavior.android_system_process_from_writable_storage", "/sdcard/Android/.cache/agent: a system process (vendor_init, user root) ran a program from shared storage, which apps can write, where Android keeps no system code"),
                ("enigm.heuristic.android_program_from_usb_debugging", "/data/local/tmp/helper: a program copied to the phone was running with the access of USB debugging, from the temporary folder of USB debugging"),
                ("enigm.heuristic.android_app_with_system_identity", "com.russian.signato.renewis: an app installed outside the system runs with the identity of Android's own system (user ID 1000)"),
            ]
        );
        assert_eq!(
            rooting_facts(&parse_processes(&ps)),
            vec!["a superuser (root) service was running: frida-server, magiskd"]
        );
        assert!(report.checks[0]
            .detail
            .ends_with("5 sign(s) of a compromised system."));
    }

    #[test]
    fn a_phone_that_cannot_list_its_processes_says_so() {
        let mut report = Report::new("android", 1);
        let inventory = Inventory {
            processes_status: "unsupported".into(),
            ..Inventory::default()
        };
        analyze(&inventory, &mut report);
        assert_eq!(report.checks[0].status, "skipped");
        // Inventories of older app versions have no process list at all.
        let mut report = Report::new("android", 1);
        analyze(&Inventory::default(), &mut report);
        assert!(report.checks.is_empty());
    }

    #[test]
    fn a_developer_debugging_an_app_from_its_folder_is_its_business() {
        // Android Studio starts lldb-server with the app's identity (run-as).
        let text = format!(
            "{ORDINARY}u:r:runas_app:s0:c181,c257,c512,c768 u0_a181 9100 9090 /data/data/com.example.dev/lldb/bin/lldb-server\nu:r:nfc_hal:s0 root 9200 1 /vendor/bin/hw/vendor.nfc-service\n"
        );
        let mut report = Report::new("android", 1);
        analyze(&inventory(&text, Vec::new()), &mut report);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}
