//! Behavioural analysis of an Android inventory: finds apps that act like
//! spyware or stalkerware even when no published indicator names them.
//!
//! Commercial stalkerware and government spyware for Android share the same
//! tradecraft, documented across public research (Lookout, ESET, Amnesty,
//! Citizen Lab, Google TAG, Echap): installed from an APK file instead of a
//! store, an icon hidden from the launcher or a name that imitates a system
//! component, and the privileged Android channels that expose the owner's
//! life: accessibility (reads the screen and keystrokes), notification access
//! (reads messages and codes), device administration (blocks removal), a
//! keyboard (keystrokes), the default SMS app, an always-on VPN (all traffic),
//! plus microphone, camera, location, SMS, call log and contacts permissions.
//!
//! Every conclusion is a deterministic combination of observed facts and is
//! reported with those facts. Nothing here is a probability, and an app that
//! passes these checks is not proven safe.
use crate::{
    android::{Inventory, Package},
    model::{bounded, Finding, Report},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Recent use of the microphone or camera while the app was not on screen.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AppOp {
    pub package: String,
    /// Android operation name, e.g. `RECORD_AUDIO` or `CAMERA`.
    pub op: String,
    /// Seconds since the last access, as reported by the phone.
    pub seconds_ago: u64,
    /// Process state of the last access (`top`, `fgsvc`, `bg`, `cch`...);
    /// `None` when the Android version does not report it.
    pub state: Option<String>,
}

/// Runtime permissions that expose the owner. Install-time permissions are
/// granted to every app that asks and say little.
pub const SENSITIVE_PERMISSIONS: &[(&str, &str)] = &[
    ("RECORD_AUDIO", "microphone"),
    ("CAMERA", "camera"),
    ("ACCESS_FINE_LOCATION", "precise location"),
    ("ACCESS_BACKGROUND_LOCATION", "background location"),
    ("READ_SMS", "SMS"),
    ("RECEIVE_SMS", "SMS"),
    ("SEND_SMS", "SMS"),
    ("RECEIVE_MMS", "SMS"),
    ("READ_CALL_LOG", "call log"),
    ("PROCESS_OUTGOING_CALLS", "call log"),
    ("READ_CONTACTS", "contacts"),
];
/// Operations queried with `dumpsys appops --op`: microphone, camera and
/// location, the three things stalkerware follows while out of sight, the
/// screen being recorded, and drawing over other apps (how spyware shows fake
/// screens or hides what it does).
pub const WATCHED_OPS: &[&str] = &[
    "RECORD_AUDIO",
    "CAMERA",
    "FINE_LOCATION",
    "COARSE_LOCATION",
    "PROJECT_MEDIA",
    "SYSTEM_ALERT_WINDOW",
];
/// Window in which an access counts as recent.
const RECENT: u64 = 14 * 86400;

/// Namespaces of Android and of the main manufacturers. Outside the system
/// image and the stores, an app using them imitates a system component.
const SYSTEM_NAMESPACES: &[&str] = &[
    "android.",
    "com.android.",
    "com.google.android.",
    "com.samsung.",
    "com.sec.android.",
    "com.qualcomm.",
    "com.qti.",
    "com.mediatek.",
    "com.huawei.",
    "com.hihonor.",
    "com.miui.",
    "com.xiaomi.",
    "com.coloros.",
    "com.oplus.",
    "com.oppo.",
    "com.heytap.",
    "com.oneplus.",
    "com.motorola.",
    "com.lge.",
    "com.sony.",
    "com.sonyericsson.",
    "com.htc.",
    "com.asus.",
    "com.nothing.",
    "com.vivo.",
    "com.bbk.",
    "com.transsion.",
    "com.zte.",
    "com.realme.",
];
/// Manufacturers by the namespaces they publish under. An app in a
/// manufacturer's namespace installed by that same manufacturer's own app
/// (Samsung Smart Switch restoring the owner's apps, Xiaomi updating its
/// apps) is that manufacturer's app, not an imitation of it.
const VENDORS: &[&[&str]] = &[
    &["com.samsung.", "com.sec."],
    &["com.miui.", "com.xiaomi."],
    &["com.huawei."],
    &["com.hihonor."],
    &[
        "com.coloros.",
        "com.oplus.",
        "com.oppo.",
        "com.heytap.",
        "com.oneplus.",
        "com.realme.",
    ],
    &["com.vivo.", "com.bbk."],
    &["com.motorola."],
    &["com.lge."],
    &["com.sony.", "com.sonyericsson."],
    &["com.asus."],
    &["com.nothing."],
    &["com.transsion."],
    &["com.zte."],
    &["com.htc."],
];
fn same_vendor(id: &str, installer: Option<&str>) -> bool {
    let Some(installer) = installer else {
        return false;
    };
    VENDORS.iter().any(|vendor| {
        vendor.iter().any(|ns| id.starts_with(ns))
            && vendor.iter().any(|ns| installer.starts_with(ns))
    })
}
/// Words stalkerware uses to pass as a system service.
const DISGUISE_WORDS: &[&str] = &[
    "system",
    "systemui",
    "service",
    "services",
    "update",
    "updater",
    "sync",
    "security",
    "framework",
    "core",
    "settings",
    "wifi",
    "battery",
    "device",
    "manager",
];
/// Words that announce monitoring.
const MONITORING_WORDS: &[&str] = &[
    "spy",
    "spyware",
    "track",
    "tracker",
    "tracking",
    "monitor",
    "monitoring",
    "keylog",
    "keylogger",
    "stealth",
    "hidden",
    "spyapp",
    "spyphone",
];
/// Real Google components that people install by hand on phones sold without
/// them (Huawei, some Chinese models). They are reported for review, never as
/// spyware behaviour, because their behaviour is that of the system.
const KNOWN_MANUAL_SYSTEM: &[&str] = &[
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.google.android.gsf.login",
    "com.android.vending",
    "com.google.android.syncadapters.contacts",
    "com.google.android.syncadapters.calendar",
];

/// Genuine Google and manufacturer apps that people install from an APK file
/// on phones that do not ship them: Google apps on Huawei phones, Huawei
/// Health and AppGallery for Huawei watches on other phones. Their names are
/// their own, not an imitation; hiding their icon would still count.
const GENUINE_APKS: &[&str] = &[
    "com.android.chrome",
    "com.google.android.apps.maps",
    "com.google.android.youtube",
    "com.google.android.gm",
    "com.google.android.apps.photos",
    "com.google.android.apps.docs",
    "com.google.android.googlequicksearchbox",
    "com.google.android.apps.messaging",
    "com.google.android.dialer",
    "com.google.android.contacts",
    "com.google.android.calendar",
    "com.google.android.keep",
    "com.google.android.apps.translate",
    "com.google.android.apps.nbu.files",
    "com.google.android.inputmethod.latin",
    "com.google.android.GoogleCamera",
    "com.google.android.apps.tachyon",
    "com.google.android.apps.meetings",
    "com.google.android.apps.authenticator2",
    "com.google.android.apps.walletnfcrel",
    "com.google.android.apps.chromecast.app",
    "com.google.android.apps.fitness",
    "com.google.android.wearable.app",
    "com.google.android.projection.gearhead",
    "com.google.android.apps.adm",
    "com.google.android.tts",
    "com.google.android.webview",
    "com.google.android.apps.youtube.music",
    "com.google.android.apps.subscriptions.red",
    "com.huawei.health",
    "com.huawei.appmarket",
    "com.huawei.hwid",
    "com.huawei.browser",
    "com.huawei.maps.app",
    "com.hihonor.health",
];

fn component_package(component: &str) -> Option<&str> {
    let (package, class) = component.trim().split_once('/')?;
    valid_package(package)
        .then_some(package)
        .filter(|_| !class.is_empty())
}
fn valid_package(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id.contains('.')
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'_')
}
/// `settings get secure enabled_accessibility_services` and similar values:
/// `pkg/cls:pkg/cls`, with `;subtype` suffixes for input methods.
pub fn parse_components(value: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in value.split(':') {
        let item = item.split(';').next().unwrap_or("").trim();
        if component_package(item).is_some() && item.len() <= 512 && !out.iter().any(|c| c == item)
        {
            out.push(item.to_string());
        }
        if out.len() >= 200 {
            break;
        }
    }
    out
}
/// Who holds each role of the phone's first user (`dumpsys role`).
pub const ROLES_COMMAND: &str = "dumpsys role 2>/dev/null; true";
/// Roles that let an app handle the phone's calls and texts, with what they
/// allow. The default SMS app is also read from the settings.
pub const CALL_ROLES: &[(&str, &str)] = &[
    ("android.app.role.SMS", "default SMS app"),
    (
        "android.app.role.DIALER",
        "default phone app (handles every call)",
    ),
    (
        "android.app.role.CALL_SCREENING",
        "call screening (sees every incoming call)",
    ),
];
/// `dumpsys role`: the holders of each role of the first user listed (the
/// phone's owner, user 0). Other users' roles are not read.
pub fn parse_roles(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut users = 0;
    let mut role: Option<&str> = None;
    for line in text.lines().take(5000) {
        let line = line.trim();
        if line.starts_with("user_id=") {
            users += 1;
            if users > 1 {
                break;
            }
        } else if let Some(name) = line.strip_prefix("name=") {
            role = (name.starts_with("android.app.role.") && name.len() <= 128).then_some(name);
        } else if let (Some(name), Some(holders)) = (role, line.strip_prefix("holders=")) {
            let holders: Vec<String> = holders
                .split(',')
                .map(str::trim)
                .filter(|h| valid_package(h))
                .take(8)
                .map(String::from)
                .collect();
            if !holders.is_empty() && out.len() < 100 {
                out.insert(name.to_string(), holders);
            }
            role = None;
        }
    }
    out
}
/// Output of a shell loop printing `key=value` per secure setting.
pub fn parse_settings(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, v)| {
            !k.is_empty()
                && k.len() <= 64
                && k.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                && !v.is_empty()
                && v != "null"
                && v.len() <= 4096
        })
        .collect()
}
/// `dumpsys device_policy`: active administrators of every user, and the
/// device or profile owner.
pub fn parse_device_admins(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut in_admins = false;
    let push = |component: &str, out: &mut Vec<String>| {
        if component_package(component).is_some()
            && component.len() <= 512
            && !out.iter().any(|c| c == component)
            && out.len() < 100
        {
            out.push(component.to_string());
        }
    };
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if trimmed.starts_with("Enabled Device Admins") {
            in_admins = true;
            continue;
        }
        if in_admins && indent <= 2 && !trimmed.is_empty() {
            in_admins = false;
        }
        if let Some(rest) = trimmed.split("admin=ComponentInfo{").nth(1) {
            if let Some(component) = rest.split('}').next() {
                push(component, &mut out);
            }
        } else if in_admins {
            if let Some(component) = trimmed.strip_suffix(':') {
                push(component, &mut out);
            }
        }
    }
    out
}
/// `cmd package query-activities ... LAUNCHER`: packages that show an icon.
/// `None` when the command is not supported, so hidden icons are not claimed.
pub fn parse_launchable(text: &str) -> Option<Vec<String>> {
    if !text.contains("activities found") && !text.contains("activity found") {
        return None;
    }
    let mut out: BTreeSet<String> = BTreeSet::new();
    for line in text.lines() {
        let token = line.trim();
        if let Some(package) = component_package(token) {
            if !token.contains(char::is_whitespace) {
                out.insert(package.to_string());
            }
        }
    }
    // Every phone has apps with an icon: an empty list is a question the
    // phone did not answer, not a phone where every app hides.
    (!out.is_empty()).then(|| out.into_iter().collect())
}
/// `dumpsys package packages` filtered to package headers, install times and
/// granted sensitive permissions. Returns permissions per package.
pub fn parse_package_grants(text: &str) -> BTreeMap<String, (BTreeSet<String>, Option<String>)> {
    let mut out: BTreeMap<String, (BTreeSet<String>, Option<String>)> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Package [") {
            current = rest
                .split(']')
                .next()
                .filter(|id| valid_package(id))
                .map(str::to_owned);
            if let Some(id) = &current {
                if out.len() < 4000 {
                    out.entry(id.clone()).or_default();
                }
            }
            continue;
        }
        let Some(entry) = current.as_ref().and_then(|id| out.get_mut(id)) else {
            continue;
        };
        if let Some(time) = trimmed.strip_prefix("firstInstallTime=") {
            if entry.1.is_none() && time.len() <= 40 {
                entry.1 = Some(time.to_string());
            }
        } else if let Some((name, state)) = trimmed.split_once(": granted=") {
            let short = name.rsplit('.').next().unwrap_or(name);
            if state.starts_with("true") && SENSITIVE_PERMISSIONS.iter().any(|(p, _)| *p == short) {
                entry.0.insert(short.to_string());
            }
        }
    }
    out
}
/// Who started each install, filtered on the phone. Read right after the
/// package list: the choice of which certificates to read depends on it.
pub const INITIATORS_COMMAND: &str =
    "dumpsys package packages 2>/dev/null | grep -E '^  Package \\[|initiatingPackageName='; true";
/// The package that started each install (`initiatingPackageName=` lines of
/// `dumpsys package`, Android 11 and later), by app.
pub fn parse_initiators(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Package [") {
            current = rest
                .split(']')
                .next()
                .filter(|id| valid_package(id))
                .map(str::to_owned);
        } else if let Some(value) = trimmed.strip_prefix("initiatingPackageName=") {
            if let Some(id) = current.take() {
                if valid_package(value) && out.len() < 4000 {
                    out.insert(id, value.to_string());
                }
            }
        }
    }
    out
}
/// When an app was last on screen and last ran without being on screen, from
/// the yearly section of the phone's usage statistics. Times are the phone's
/// local time, as it prints them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    pub package: String,
    pub last_visible: Option<String>,
    pub last_background: Option<String>,
}
/// The phone's clock, then one line per app of the yearly usage statistics
/// (Android 10 and later: before, they do not say when an app was last on
/// screen), filtered on the phone to stay small.
pub const USAGE_COMMAND: &str = "date '+#now %Y-%m-%d %H:%M:%S'; dumpsys usagestats 2>/dev/null | sed -n '/In-memory yearly stats/,/UsageStatsDatabase/p' | grep -E '^ +timeRange=|^ +package=[A-Za-z0-9._]+ totalTimeUsed='; true";
const MAX_USAGE: usize = 5000;
fn quoted<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let start = line.find(&format!(" {key}=\""))? + key.len() + 3;
    let value = &line[start..];
    let value = &value[..value.find('"')?];
    // The epoch means "never" in these statistics.
    (is_phone_time(value) && !value.starts_with("1970-")).then_some(value)
}
fn is_phone_time(value: &str) -> bool {
    value.len() == 19
        && value.bytes().enumerate().all(|(i, c)| match i {
            4 | 7 => c == b'-',
            10 => c == b' ',
            13 | 16 => c == b':',
            _ => c.is_ascii_digit(),
        })
}
/// The start of a `timeRange="24/11/2026, 16:27 – 10/12/2026, 11:34"`,
/// written in the phone's locale: day and month may come in either order, so
/// the later reading is kept, which can only make the records look shorter.
fn range_start(line: &str) -> Option<String> {
    let range = line.split_once("timeRange=\"")?.1;
    let start = range.split('\u{2013}').next()?;
    let numbers: Vec<u32> = start
        .split(|c: char| !c.is_ascii_digit())
        .filter(|n| !n.is_empty())
        .filter_map(|n| n.parse().ok())
        .collect();
    let readings = match numbers.as_slice() {
        // 2026-11-24, 16:27
        [y, m, d, ..] if *y >= 1000 => vec![(*y, *m, *d)],
        // 24/11/2026 or 11/24/2026
        [a, b, y, ..] if *y >= 1000 => vec![(*y, *b, *a), (*y, *a, *b)],
        _ => return None,
    };
    readings
        .into_iter()
        .filter(|(_, m, d)| (1..=12).contains(m) && (1..=31).contains(d))
        .map(|(y, m, d)| format!("{y:04}-{m:02}-{d:02} 23:59:59"))
        .max()
}
/// Output of `USAGE_COMMAND`: the phone's time, when the yearly records
/// began, and each app's last times.
pub fn parse_usage(text: &str) -> (Option<String>, Option<String>, Vec<Usage>) {
    let mut now = None;
    let mut since = None;
    let mut usage: BTreeMap<String, Usage> = BTreeMap::new();
    for line in text.lines() {
        if let Some(value) = line.trim().strip_prefix("#now ") {
            now = is_phone_time(value).then(|| value.to_string());
            continue;
        }
        if line.trim_start().starts_with("timeRange=") {
            since = since.or_else(|| range_start(line));
            continue;
        }
        let Some(rest) = line.trim_start().strip_prefix("package=") else {
            continue;
        };
        let package = rest.split(' ').next().unwrap_or_default();
        if !valid_package(package) || (usage.len() >= MAX_USAGE && !usage.contains_key(package)) {
            continue;
        }
        let entry = usage.entry(package.to_string()).or_insert_with(|| Usage {
            package: package.to_string(),
            ..Usage::default()
        });
        // The latest time wins when an app appears more than once.
        let later = |old: &mut Option<String>, new: Option<&str>| {
            if let Some(new) = new {
                if old.as_deref().is_none_or(|o| o < new) {
                    *old = Some(new.to_string());
                }
            }
        };
        later(&mut entry.last_visible, quoted(line, "lastTimeVisible"));
        later(
            &mut entry.last_background,
            quoted(line, "lastTimeComponentUsed"),
        );
    }
    (now, since, usage.into_values().collect())
}
/// Seconds of a `YYYY-MM-DD HH:MM:SS` phone time from an arbitrary origin
/// (days from the civil calendar), enough to subtract two of them.
fn phone_seconds(value: &str) -> Option<i64> {
    if !is_phone_time(value) {
        return None;
    }
    let n = |range: std::ops::Range<usize>| value[range].parse::<i64>().ok();
    let (year, month, day) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hour, minute, second) = (n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Days from 1 March of year 0 (Howard Hinnant's days_from_civil).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}
/// Whole days from `from` to `to`, both in the phone's local time.
fn days_between(from: &str, to: &str) -> Option<i64> {
    Some((phone_seconds(to)? - phone_seconds(from)?).div_euclid(86_400))
}
/// How often each app woke the phone since it started, from the alarm
/// statistics (`dumpsys alarm`), filtered on the phone: its uptime, then one
/// line per app such as `  u0a170:com.google.android.gms +48s441ms running, 1289 wakeups:`.
pub const ALARMS_COMMAND: &str = "dumpsys alarm 2>/dev/null | grep -E '^  Runtime uptime \\(elapsed\\)|^  (u[0-9]+a[0-9]+|[0-9]+):[A-Za-z0-9._]+ \\+.* wakeups:$'; true";
/// Output of `ALARMS_COMMAND`: seconds since the phone started and the
/// wakeups of each app in that time.
pub fn parse_alarm_wakeups(text: &str) -> (Option<u64>, Vec<(String, u64)>) {
    let mut uptime = None;
    let mut apps: BTreeMap<String, u64> = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Runtime uptime (elapsed): +") {
            uptime = parse_duration(rest);
            continue;
        }
        let Some((owner, rest)) = trimmed.split_once(' ') else {
            continue;
        };
        let Some(package) = owner.split_once(':').map(|(_, p)| p) else {
            continue;
        };
        let Some(count) = rest
            .strip_suffix(" wakeups:")
            .and_then(|r| r.rsplit(' ').next())
            .and_then(|n| n.parse::<u64>().ok())
        else {
            continue;
        };
        if valid_package(package) && (apps.len() < MAX_USAGE || apps.contains_key(package)) {
            *apps.entry(package.to_string()).or_default() += count;
        }
    }
    (uptime, apps.into_iter().collect())
}
/// Woke the phone at least this often on average: once an hour.
const WAKEUPS_PER_DAY: u64 = 24;
/// Wakeups a day of one app, when the phone has run for at least a day.
fn wakeups_per_day(inventory: &Inventory, id: &str) -> Option<u64> {
    let uptime = inventory.alarm_uptime.filter(|u| *u >= 86_400)?;
    let (_, count) = inventory.alarm_wakeups.iter().find(|(p, _)| p == id)?;
    Some(count * 86_400 / uptime)
}
/// An app that ran in the last two days without having been on screen for
/// two weeks or more: what stalkerware does once installed, and also what
/// sync, backup and companion apps do, so it only weighs with other signs.
const RAN_RECENTLY_DAYS: i64 = 2;
const UNSEEN_DAYS: i64 = 14;
fn works_unseen(inventory: &Inventory, id: &str) -> Option<String> {
    // Records that could not be read say nothing about any app.
    if inventory.usage_status != "completed" {
        return None;
    }
    let now = inventory.usage_now.as_deref()?;
    // The records start over each year: an app absent from them, or last seen
    // long ago, only counts when they cover at least the unseen period.
    if days_between(inventory.usage_since.as_deref()?, now)? < UNSEEN_DAYS {
        return None;
    }
    let usage = inventory.usage.iter().find(|u| u.package == id);
    // Working: it ran in the last two days, or it keeps waking the phone.
    let ran = usage
        .and_then(|u| days_between(u.last_background.as_deref()?, now))
        .is_some_and(|days| (0..RAN_RECENTLY_DAYS).contains(&days));
    let wakeups = wakeups_per_day(inventory, id).filter(|n| *n >= WAKEUPS_PER_DAY);
    if !ran && wakeups.is_none() {
        return None;
    }
    let unseen = match usage.and_then(|u| u.last_visible.as_deref()) {
        None => "has never been on screen in the phone's usage records".to_string(),
        Some(seen) => {
            let days = days_between(seen, now)?;
            if days < UNSEEN_DAYS {
                return None;
            }
            format!("has not been on screen for {days} days")
        }
    };
    let working = match wakeups {
        Some(n) => format!("wakes the phone about {n} times a day"),
        None => "runs in the background".to_string(),
    };
    Some(format!("{working} but {unseen}"))
}
/// Durations such as `4d23h1m`, `12h3m2s125ms` or `0ms`.
fn parse_duration(text: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut number = String::new();
    let mut chars = text.chars().peekable();
    let mut any = false;
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let value: u64 = number.parse().ok()?;
        number.clear();
        let seconds = match c {
            'd' => value * 86400,
            'h' => value * 3600,
            'm' if chars.peek() == Some(&'s') => {
                chars.next();
                0
            }
            'm' => value * 60,
            's' => value,
            _ => return None,
        };
        total = total.saturating_add(seconds);
        any = true;
    }
    (any && number.is_empty()).then_some(total)
}
/// Whether an access was made in a state that is not on screen; accesses
/// without a state (Android 10 and before) do not say.
fn off_screen(state: Option<&str>) -> bool {
    state.is_some_and(|s| !["top", "pers"].contains(&s))
}
/// Output of `dumpsys appops --op <OP>` for each watched operation, separated
/// by `#op <OP>` lines. Handles the per-state `Access:` format (Android 11+)
/// and the older single-line `time=+... ago` format. Android keeps the last
/// access of each state: the latest on screen and the latest off screen are
/// both kept, so that opening an app does not cover what it did unseen.
pub fn parse_app_ops(text: &str) -> Vec<AppOp> {
    let mut out: Vec<AppOp> = Vec::new();
    let mut package: Option<String> = None;
    let mut op: Option<String> = None;
    let record =
        |package: &str, op: &str, seconds: u64, state: Option<String>, out: &mut Vec<AppOp>| {
            let unseen = off_screen(state.as_deref());
            if let Some(existing) = out.iter_mut().find(|o| {
                o.package == package && o.op == op && off_screen(o.state.as_deref()) == unseen
            }) {
                if seconds < existing.seconds_ago {
                    existing.seconds_ago = seconds;
                    existing.state = state;
                }
            } else if out.len() < 2000 {
                out.push(AppOp {
                    package: package.into(),
                    op: op.into(),
                    seconds_ago: seconds,
                    state,
                });
            }
        };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("#op ") || trimmed.starts_with("Uid ") {
            package = None;
            op = None;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Package ") {
            package = rest
                .trim_end_matches(':')
                .split_whitespace()
                .next()
                .filter(|id| valid_package(id))
                .map(str::to_owned);
            op = None;
            continue;
        }
        let Some(pkg) = package.clone() else { continue };
        if trimmed.starts_with("Access: [") {
            // Handled below with the current operation.
        } else if let Some((name, rest)) = trimmed.split_once(" (") {
            if WATCHED_OPS.contains(&name) {
                op = Some(name.to_string());
                if let Some(time) = rest.split("time=+").nth(1) {
                    if let Some(seconds) = time.split_whitespace().next().and_then(parse_duration) {
                        record(&pkg, name, seconds, None, &mut out);
                    }
                }
            } else if name.bytes().all(|c| c.is_ascii_uppercase() || c == b'_') {
                op = None;
            }
            continue;
        }
        let Some(current) = op.clone() else { continue };
        if let Some(rest) = trimmed.strip_prefix("Access: [") {
            let state = rest
                .split(']')
                .next()
                .and_then(|s| s.split('-').next())
                .filter(|s| {
                    !s.is_empty() && s.len() <= 12 && s.bytes().all(|c| c.is_ascii_lowercase())
                })
                .map(str::to_owned);
            let ago = rest
                .split("(-")
                .nth(1)
                .and_then(|r| r.split(')').next())
                .and_then(parse_duration);
            if let Some(seconds) = ago {
                record(&pkg, &current, seconds, state, &mut out);
            }
        }
    }
    out
}
/// System properties that describe the integrity of the Android build.
pub const INTEGRITY_PROPERTIES: &[&str] = &[
    "ro.debuggable",
    "ro.secure",
    "ro.adb.secure",
    "ro.build.tags",
    "ro.build.type",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro.boot.vbmeta.device_state",
    "ro.build.version.release",
    // Compared with Google's latest bulletin (platform.rs).
    "ro.build.version.security_patch",
];
/// `getprop` output (`[key]: [value]`), restricted to integrity properties.
pub fn parse_properties(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let (key, value) = line.trim().split_once("]: [")?;
            let key = key.strip_prefix('[')?;
            let value = value.strip_suffix(']')?;
            (INTEGRITY_PROPERTIES.contains(&key) && value.len() <= 128)
                .then(|| (key.to_string(), value.to_string()))
        })
        .collect()
}
/// Superuser binaries probed with `ls`; only absolute paths ending in `su`
/// or `magisk` are kept.
pub fn parse_su_paths(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let path = line.trim();
        if path.starts_with('/')
            && (path.ends_with("/su") || path.ends_with("/magisk"))
            && path.len() <= 128
            && !path.contains(char::is_whitespace)
            && !out.iter().any(|p| p == path)
        {
            out.push(path.to_string());
        }
    }
    out
}
/// Paths checked for superuser binaries.
pub const SU_PATHS: &[&str] = &[
    "/system/bin/su",
    "/system/xbin/su",
    "/system/sbin/su",
    "/sbin/su",
    "/su/bin/su",
    "/vendor/bin/su",
    "/data/local/su",
    "/data/local/bin/su",
    "/data/local/xbin/su",
    "/system/bin/magisk",
    "/sbin/magisk",
    "/debug_ramdisk/magisk",
];

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Origin {
    System,
    Store,
    /// Another installer app: an MDM agent, a third-party store.
    OtherInstaller,
    /// An installer that did not come from a store itself: how a dropper
    /// installs the spyware it carries.
    SideloadedInstaller,
    /// Installed from an APK file.
    ApkFile,
    /// Installed from a computer over USB (ADB): how police and border
    /// spyware such as NoviSpy and EagleMsgSpy is installed with the phone
    /// in hand.
    Usb,
}
fn origin(inventory: &Inventory, package: &Package) -> Origin {
    if package.system {
        Origin::System
    } else if package.from_store() {
        Origin::Store
    } else if package.over_usb() {
        Origin::Usb
    } else if package
        .installer
        .as_deref()
        .is_none_or(|i| crate::android::SIDELOAD_INSTALLERS.contains(&i))
    {
        Origin::ApkFile
    } else if package
        .installer
        .as_deref()
        .and_then(|i| inventory.trusted(i))
        == Some(false)
    {
        Origin::SideloadedInstaller
    } else {
        Origin::OtherInstaller
    }
}

/// What one app can do and how it hides, as observed on the phone.
#[derive(Debug, Default)]
struct Profile {
    channels: Vec<&'static str>,
    capabilities: BTreeSet<&'static str>,
    hidden: bool,
    imitates_system: bool,
    disguise_words: Vec<String>,
    monitoring_words: Vec<String>,
    background_use: Vec<String>,
    /// The microphone or camera used while not on screen.
    background_recording: bool,
    /// Location followed while not on screen: ordinary for navigation and
    /// fitness apps, so it only weighs together with concealment.
    background_location: bool,
    /// Its restricted settings were allowed, which Android blocks for apps
    /// from outside the stores (Android 13 and later).
    unlocked: bool,
    /// Unlocked while Play Protect was turned off: the steps NoviSpy's
    /// installers took by hand, which weigh as concealment.
    tampered: bool,
    /// Ran recently without being on screen for weeks (`works_unseen`).
    unseen: Option<String>,
    /// Its records name a store it did not come from (see
    /// `Package::store_claimed_over_usb`).
    claimed_store: Option<String>,
}
fn words(id: &str, list: &[&str]) -> Vec<String> {
    let mut found: Vec<String> = id
        .split(['.', '_'])
        .map(str::to_ascii_lowercase)
        .filter(|w| list.contains(&w.as_str()))
        .collect();
    found.dedup();
    found
}
fn ago(seconds: u64) -> String {
    match seconds {
        s if s < 3600 => format!("{} min ago", (s / 60).max(1)),
        s if s < 2 * 86400 => format!("{} h ago", s / 3600),
        s => format!("{} days ago", s / 86400),
    }
}
fn profile(inventory: &Inventory, package: &Package) -> Profile {
    let id = package.id.as_str();
    let owns = |components: &[String]| components.iter().any(|c| component_package(c) == Some(id));
    let mut p = Profile::default();
    if owns(&inventory.accessibility_services) {
        p.channels
            .push("accessibility service enabled (can read the screen and typing)");
    }
    if owns(&inventory.notification_listeners) {
        p.channels
            .push("notification access (can read messages and codes)");
    }
    if owns(&inventory.device_admins) {
        p.channels
            .push("device administrator (can block its removal)");
    }
    if owns(&inventory.input_methods)
        || inventory
            .default_input_method
            .as_deref()
            .and_then(component_package)
            == Some(id)
    {
        p.channels.push("keyboard enabled (can record typing)");
    }
    for (role, channel) in CALL_ROLES {
        let holds = inventory
            .roles
            .get(*role)
            .is_some_and(|holders| holders.iter().any(|h| h == id));
        let sms = *role == "android.app.role.SMS" && inventory.default_sms.as_deref() == Some(id);
        if holds || sms {
            p.channels.push(channel);
        }
    }
    if inventory.always_on_vpn.as_deref() == Some(id) {
        p.channels.push("always-on VPN (receives all traffic)");
    }
    for (permission, capability) in SENSITIVE_PERMISSIONS {
        if package.granted.iter().any(|g| g == permission) {
            p.capabilities.insert(capability);
        }
    }
    // Icons are listed for the phone's main user: an app installed only in
    // another space (a work profile, Secure Folder) shows its icon there.
    let elsewhere = inventory
        .recorded
        .iter()
        .any(|r| r.id == id && r.installed == Some(false));
    p.hidden = !elsewhere
        && inventory
            .launchable
            .as_ref()
            .is_some_and(|ids| !ids.iter().any(|l| l == id));
    p.imitates_system = SYSTEM_NAMESPACES.iter().any(|ns| id.starts_with(ns))
        && !GENUINE_APKS.contains(&id)
        && !same_vendor(id, package.installer.as_deref());
    p.unlocked = inventory.restricted_allowed.iter().any(|a| a == id);
    p.tampered = p.unlocked
        && crate::android_integrity::protection_off(
            inventory,
            origin(inventory, package) == Origin::Usb,
        );
    p.disguise_words = words(id, DISGUISE_WORDS);
    p.monitoring_words = words(id, MONITORING_WORDS);
    p.unseen = works_unseen(inventory, id);
    p.claimed_store = package
        .store_claimed_over_usb()
        .then(|| package.installer.clone())
        .flatten();
    off_screen_use(inventory, id, &mut p);
    p
}
/// The most recent access of each kind while the app was not on screen;
/// precise and approximate location count as one.
fn off_screen_use(inventory: &Inventory, id: &str, p: &mut Profile) {
    let mut latest: BTreeMap<&'static str, u64> = BTreeMap::new();
    for op in inventory.app_ops.iter().filter(|o| o.package == id) {
        let off_screen = off_screen(op.state.as_deref());
        // Drawing over other apps is shown on screen by definition: a recent
        // use is a capability, not out-of-sight use. Ordinary chat bubbles
        // and screen dimmers use it too, so it only adds to other signs.
        if op.op == "SYSTEM_ALERT_WINDOW" {
            if op.seconds_ago <= RECENT {
                p.capabilities.insert("drawing over other apps");
            }
            continue;
        }
        if off_screen && op.seconds_ago <= RECENT {
            let what = match op.op.as_str() {
                "CAMERA" => "the camera",
                "RECORD_AUDIO" => "the microphone",
                "PROJECT_MEDIA" => "screen recording",
                _ => "location",
            };
            let seconds = latest.entry(what).or_insert(op.seconds_ago);
            *seconds = (*seconds).min(op.seconds_ago);
        }
    }
    p.background_recording = latest.contains_key("the microphone")
        || latest.contains_key("the camera")
        || latest.contains_key("screen recording");
    p.background_location = latest.contains_key("location");
    for what in [
        "the microphone",
        "the camera",
        "screen recording",
        "location",
    ] {
        if let Some(seconds) = latest.get(what) {
            p.background_use.push(if what == "screen recording" {
                format!("recorded the screen while not on screen {}", ago(*seconds))
            } else {
                format!("used {what} while not on screen {}", ago(*seconds))
            });
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Combination seen in spyware: reported as a behavioural detection.
    SpywareBehaviour,
    /// Capabilities worth checking: reported as a review point.
    Review,
    None,
}
fn verdict(origin: Origin, id: &str, p: &Profile) -> Verdict {
    // Working out of sight under a system-like name is how stalkerware that
    // keeps its icon passes as a system service.
    let disguised_worker = p.unseen.is_some() && !p.disguise_words.is_empty();
    let conceals = p.hidden
        || p.imitates_system
        || p.tampered
        || disguised_worker
        || p.claimed_store.is_some();
    let sensitive = p.capabilities.len();
    let channels = p.channels.len();
    // Recording out of sight always weighs; following the location only for
    // an app that also hides.
    let background = p.background_recording || (conceals && p.background_location);
    match origin {
        Origin::System => Verdict::None,
        Origin::Store => {
            if channels >= 3 {
                Verdict::Review
            } else {
                Verdict::None
            }
        }
        Origin::ApkFile | Origin::Usb | Origin::OtherInstaller | Origin::SideloadedInstaller => {
            // Installed over USB, hidden and with access to the owner's life:
            // the phone was in someone's hands.
            let usb = origin == Origin::Usb && (channels >= 1 || sensitive >= 2);
            let strong = origin != Origin::OtherInstaller
                && !KNOWN_MANUAL_SYSTEM.contains(&id)
                && conceals
                && (usb || (channels >= 1 && sensitive >= 2) || sensitive >= 4 || background);
            if strong {
                Verdict::SpywareBehaviour
            } else if channels >= 1
                || p.claimed_store.is_some()
                || sensitive >= 4
                || background
                || p.imitates_system
                || !p.monitoring_words.is_empty()
                || (p.hidden && sensitive >= 1)
            {
                Verdict::Review
            } else {
                Verdict::None
            }
        }
    }
}
fn describe(package: &Package, origin: Origin, p: &Profile) -> String {
    let mut facts: Vec<String> = vec![match origin {
        Origin::ApkFile => "installed from an APK file, not from an app store".into(),
        Origin::Usb => "installed from a computer over USB (ADB), not from an app store".into(),
        Origin::SideloadedInstaller => format!(
            "installed by {}, an app that did not come from an app store either",
            package.installer.as_deref().unwrap_or("another app")
        ),
        Origin::OtherInstaller => format!(
            "installed by {}",
            package.installer.as_deref().unwrap_or("another app")
        ),
        Origin::Store => format!(
            "installed from {}",
            package.installer.as_deref().unwrap_or("a store")
        ),
        Origin::System => "pre-installed".into(),
    }];
    if let Some(time) = &package.first_install {
        facts.push(format!("first installed {time} (phone time)"));
    }
    if let Some(store) = &p.claimed_store {
        facts.push(format!(
            "its records name {store} as installer, but the install was started from a computer"
        ));
    }
    if p.hidden {
        facts.push("no icon in the app launcher".into());
    }
    if p.unlocked {
        facts.push("its restricted settings were allowed, which Android blocks for apps from outside the stores".into());
    }
    if p.imitates_system {
        facts.push("its name imitates an Android or manufacturer component".into());
    } else if !p.disguise_words.is_empty() {
        facts.push(format!(
            "its name uses system-like words ({})",
            p.disguise_words.join(", ")
        ));
    }
    if !p.monitoring_words.is_empty() {
        facts.push(format!(
            "its name refers to monitoring ({})",
            p.monitoring_words.join(", ")
        ));
    }
    facts.extend(p.channels.iter().map(ToString::to_string));
    if !p.capabilities.is_empty() {
        facts.push(format!(
            "permissions granted: {}",
            p.capabilities
                .iter()
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    facts.extend(p.background_use.iter().cloned());
    facts.extend(p.unseen.iter().cloned());
    format!("{}: {}", package.id, facts.join("; "))
}
fn finding(
    rule: &str,
    category: &str,
    severity: &str,
    confidence: &str,
    evidence: &str,
    limitations: Vec<String>,
    recommendation: &str,
) -> Finding {
    let digest = Sha256::digest(format!("{rule}\0{evidence}").as_bytes());
    Finding {
        id: format!("behavior.{}", crate::hex(&digest))[..49].into(),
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
        limitations,
        recommendation: recommendation.into(),
    }
}

/// Coverage of the behavioural data, so that a missing source is reported as
/// such instead of looking like a clean result.
fn coverage(inventory: &Inventory) -> (String, &'static str) {
    let mut read = Vec::new();
    let mut missing = Vec::new();
    let mut part = |ok: bool, name: &'static str| {
        if ok {
            read.push(name)
        } else {
            missing.push(name)
        }
    };
    part(
        inventory.settings_status == "completed",
        "accessibility, notification, keyboard, SMS and VPN settings",
    );
    part(
        inventory.admins_status == "completed",
        "device administrators",
    );
    part(
        inventory.roles_status == "completed",
        "default phone and call screening apps",
    );
    part(inventory.launchable.is_some(), "launcher icons");
    part(
        inventory.permissions_status == "completed",
        "granted permissions",
    );
    part(
        inventory.app_ops_status == "completed",
        "recent microphone, camera and location use",
    );
    part(
        inventory.integrity_status == "completed",
        "system integrity",
    );
    part(
        inventory.usage_status == "completed",
        "when apps were last on screen and last ran",
    );
    let status = if read.is_empty() {
        "unsupported"
    } else if missing.is_empty() {
        "completed"
    } else {
        "skipped"
    };
    let mut detail = format!(
        "Read: {}.",
        if read.is_empty() {
            "nothing".into()
        } else {
            read.join(", ")
        }
    );
    if !missing.is_empty() {
        detail.push_str(&format!(
            " Not available on this phone: {}.",
            missing.join(", ")
        ));
    }
    (detail, status)
}

/// Adds behavioural findings to the report and returns the IDs of the apps
/// that received their own finding.
pub fn analyze(inventory: &Inventory, report: &mut Report) -> BTreeSet<String> {
    let mut reported = BTreeSet::new();
    if inventory.behavior_status.is_empty() {
        // Inventory written by an app version without behavioural collection.
        return reported;
    }
    let mut detections = 0;
    let mut reviews = 0;
    let mut examined = 0;
    for package in inventory.packages.iter().take(crate::android::MAX_PACKAGES) {
        let origin = origin(inventory, package);
        if origin == Origin::System || inventory.enigm_app(&package.id) {
            continue;
        }
        examined += 1;
        let p = profile(inventory, package);
        let verdict = verdict(origin, &package.id, &p);
        if verdict == Verdict::None || report.findings.len() >= 500 {
            continue;
        }
        let evidence = describe(package, origin, &p);
        let item = if verdict == Verdict::SpywareBehaviour {
            detections += 1;
            finding(
                "enigm.behavior.android_spyware_profile",
                "android_spyware_behavior",
                "high",
                "medium",
                &evidence,
                vec![
                    "Behavioural detection: no published indicator names this app. Its combination of concealment and surveillance capabilities is the one used by stalkerware and mercenary spyware.".into(),
                    "Parental-control, anti-theft and device-management tools can behave the same way when installed knowingly by the owner.".into(),
                ],
                "If you did not install this app yourself, do not uninstall it yet: preserve the report, keep the phone away from sensitive conversations and contact a qualified incident responder or a support organisation for people targeted by surveillance.",
            )
        } else {
            reviews += 1;
            finding(
                "enigm.heuristic.android_surveillance_capabilities",
                "android_surveillance_capabilities",
                if p.channels.len() >= 2 || p.background_recording || p.imitates_system { "medium" } else { "low" },
                "low",
                &evidence,
                vec!["Review point: these capabilities are needed by some legitimate apps (password managers, accessibility tools, smartwatch companions, security suites). They are not, on their own, a sign of infection.".into()],
                "Check that you recognise this app and installed it yourself. If not, remove its special access in Settings and seek expert review.",
            )
        };
        reported.insert(package.id.clone());
        let mut item = item;
        item.subject = Some(format!("app {}", package.id));
        report.findings.push(item);
    }
    integrity(inventory, report);
    crate::android_processes::analyze(inventory, report);
    crate::android_integrity::analyze(inventory, report);
    let (detail, status) = coverage(inventory);
    report.check(
        "android_behavior",
        status,
        &format!(
            "{examined} apps not pre-installed were checked for spyware behaviour: hidden icons, names imitating system components, special access and sensitive permissions. {detections} matched the spyware profile and {reviews} are listed for review. {detail} This analysis cannot see apps hidden by a root exploit or a modified system."
        ),
    );
    reported
}
fn integrity(inventory: &Inventory, report: &mut Report) {
    if inventory.integrity_status != "completed" {
        return;
    }
    let props = &inventory.properties;
    let prop = |key: &str| props.get(key).map(String::as_str);
    let mut facts: Vec<String> = Vec::new();
    let mut severity = "low";
    if !inventory.su_paths.is_empty() {
        facts.push(format!(
            "superuser (root) binaries present: {}",
            inventory.su_paths.join(", ")
        ));
        severity = "high";
    }
    // Rooting tools that were running, seen in the process list, and a
    // system image or partitions changed.
    let tools = crate::android_processes::rooting_facts(&inventory.processes);
    let tampered = crate::android_integrity::integrity_facts(inventory);
    if !tools.is_empty() || !tampered.is_empty() {
        facts.extend(tools);
        facts.extend(tampered);
        severity = "high";
    }
    if inventory.selinux.as_deref() == Some("Permissive") {
        facts.push("SELinux is permissive: the system's app isolation is disabled".into());
        severity = "high";
    }
    if prop("ro.debuggable") == Some("1") || prop("ro.secure") == Some("0") {
        facts.push("the system is a debuggable build".into());
        if severity == "low" {
            severity = "medium";
        }
    }
    // Some low-cost phones leave the factory signed with test keys: a
    // weakness, but alone not a sign that someone modified this one.
    if prop("ro.build.tags").is_some_and(|t| t.contains("test-keys")) {
        facts.push("the system is signed with test keys (custom or modified firmware)".into());
    }
    if prop("ro.adb.secure") == Some("0") {
        facts.push("USB debugging accepts computers without asking".into());
        if severity == "low" {
            severity = "medium";
        }
    }
    if prop("ro.boot.verifiedbootstate").is_some_and(|s| s == "orange")
        || prop("ro.boot.flash.locked") == Some("0")
        || prop("ro.boot.vbmeta.device_state") == Some("unlocked")
    {
        facts.push(
            "the bootloader is unlocked: the system can be modified with physical access".into(),
        );
    }
    let mut detail = "Checked superuser binaries, SELinux mode, build signature, debuggable flags and bootloader lock.".to_string();
    if facts.is_empty() {
        detail.push_str(" No sign of a modified system was found.");
    } else if report.findings.len() < 500 {
        detail.push_str(&format!(" {} sign(s) of a modified system.", facts.len()));
        report.findings.push(finding(
            "enigm.heuristic.android_system_integrity",
            "android_system_integrity",
            severity,
            "medium",
            &format!("System integrity: {}", facts.join("; ")),
            vec!["Review point: rooting or unlocking a phone is sometimes done by its owner. It also removes the protections that keep spyware out and lets it hide from scans like this one.".into()],
            "If you did not modify this phone yourself, ask an expert to review it before using it for sensitive conversations: a modified system loses protections that stop spyware.",
        ));
    }
    report.check("android_system_integrity", "completed", &detail);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_component_settings_and_rejects_noise() {
        assert_eq!(
            parse_components(
                "com.evil.spy/com.evil.spy.Acc:com.google.android.marvin.talkback/.TalkBackService"
            ),
            vec![
                "com.evil.spy/com.evil.spy.Acc",
                "com.google.android.marvin.talkback/.TalkBackService"
            ]
        );
        assert_eq!(
            parse_components("com.a.kbd/.Ime;-921088104:com.b.kbd/.Ime"),
            vec!["com.a.kbd/.Ime", "com.b.kbd/.Ime"]
        );
        assert!(parse_components("null").is_empty());
        assert!(parse_components("bad;rm -rf/x").is_empty());
        let settings = parse_settings(
            "enabled_accessibility_services=com.evil.spy/.Acc\nsms_default_application=com.google.android.apps.messaging\nalways_on_vpn_app=null\nBad Key=1\n",
        );
        assert_eq!(settings.len(), 2);
        assert_eq!(
            settings["sms_default_application"],
            "com.google.android.apps.messaging"
        );
    }
    #[test]
    fn parses_device_admins_from_dumpsys() {
        let text = "Current Device Policy Manager state:\n  Immutable state:\n    mHasFeature=true\n  Device Owner: \n    admin=ComponentInfo{com.corp.mdm/com.corp.mdm.Admin}\n  Enabled Device Admins (User 0, provisioningState: 3):\n    com.google.android.gms/com.google.android.gms.mdm.receivers.MdmDeviceAdminReceiver:\n      uid=10146\n      policies:\n        force-lock\n    com.evil.spy/com.evil.spy.AdminReceiver:\n      uid=10333\n  Encryption Status: per-user\n    fake/notadmin:\n";
        assert_eq!(
            parse_device_admins(text),
            vec![
                "com.corp.mdm/com.corp.mdm.Admin",
                "com.google.android.gms/com.google.android.gms.mdm.receivers.MdmDeviceAdminReceiver",
                "com.evil.spy/com.evil.spy.AdminReceiver"
            ]
        );
    }
    #[test]
    fn the_enigm_app_from_a_store_is_not_reviewed_but_its_name_from_an_apk_is() {
        let mut inv = inventory(vec![package(
            "io.enigm.app",
            Some("com.android.vending"),
            &["RECORD_AUDIO", "CAMERA"],
        )]);
        inv.always_on_vpn = Some("io.enigm.app".into());
        inv.notification_listeners = vec!["io.enigm.app/.N".into()];
        inv.accessibility_services = vec!["io.enigm.app/.A".into()];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report.findings.is_empty());
        // The same name from an APK file, hidden: reviewed like any other app.
        inv.packages = vec![package("io.enigm.app", None, &["RECORD_AUDIO", "CAMERA"])];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert_eq!(
            report.findings[0].rule,
            "enigm.behavior.android_spyware_profile"
        );
    }
    #[test]
    fn parses_launcher_activities_only_when_supported() {
        let text = "3 activities found:\n  Activity #0:\n    priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false\n    com.whatsapp/.Main\n  Activity #1:\n    com.android.settings/.Settings\n";
        assert_eq!(
            parse_launchable(text),
            Some(vec!["com.android.settings".into(), "com.whatsapp".into()])
        );
        assert_eq!(parse_launchable("Unknown command: query-activities"), None);
    }
    #[test]
    fn parses_granted_sensitive_permissions_per_package() {
        let text = "  Package [com.evil.spy] (5f1c2a3):\n    firstInstallTime=2026-11-20 09:13:44\n      android.permission.RECEIVE_BOOT_COMPLETED: granted=true\n      android.permission.RECORD_AUDIO: granted=true, flags=[ USER_SET ]\n      android.permission.CAMERA: granted=false, flags=[ USER_SET ]\n      android.permission.ACCESS_FINE_LOCATION: granted=true, flags=[ USER_SET ]\n  Package [com.whatsapp] (abc):\n      android.permission.READ_CONTACTS: granted=true\n";
        let grants = parse_package_grants(text);
        let spy = &grants["com.evil.spy"];
        assert_eq!(
            spy.0.iter().cloned().collect::<Vec<_>>(),
            vec!["ACCESS_FINE_LOCATION", "RECORD_AUDIO"]
        );
        assert_eq!(spy.1.as_deref(), Some("2026-11-20 09:13:44"));
        assert!(grants["com.whatsapp"].0.contains("READ_CONTACTS"));
    }
    #[test]
    fn parses_app_ops_in_both_formats() {
        assert_eq!(parse_duration("4d23h1m"), Some(4 * 86400 + 23 * 3600 + 60));
        assert_eq!(parse_duration("12h3m2s125ms"), Some(12 * 3600 + 182));
        assert_eq!(parse_duration("0ms"), Some(0));
        assert_eq!(parse_duration("abc"), None);
        let modern = "#op RECORD_AUDIO\nCurrent AppOps Service state:\n  Uid 10333:\n    state=cch\n    Package com.evil.spy:\n      RECORD_AUDIO (allow):\n        null=[\n          Access: [fgsvc-s] 2026-11-24 21:00:00.000 (-2h3m4s5ms) duration=+20m\n          Access: [top-s] 2026-11-20 10:00:00.000 (-4d23h) duration=+1s\n        ]\n  Uid 10201:\n    Package com.whatsapp:\n      RECORD_AUDIO (allow):\n        null=[\n          Access: [top-s] 2026-11-24 22:00:00.000 (-1h) duration=+5s\n        ]\n#op CAMERA\n  Uid 10333:\n    Package com.evil.spy:\n      CAMERA (allow): time=+3d2h ago; duration=+1s\n";
        let ops = parse_app_ops(modern);
        // The microphone on screen and off screen, the camera, and WhatsApp's.
        assert_eq!(ops.len(), 4);
        let spy_mic = ops
            .iter()
            .find(|o| o.package == "com.evil.spy" && o.op == "RECORD_AUDIO")
            .unwrap();
        assert_eq!(spy_mic.seconds_ago, 2 * 3600 + 3 * 60 + 4);
        assert_eq!(spy_mic.state.as_deref(), Some("fgsvc"));
        let spy_cam = ops.iter().find(|o| o.op == "CAMERA").unwrap();
        assert_eq!(spy_cam.state, None);
        assert_eq!(spy_cam.seconds_ago, 3 * 86400 + 7200);
    }
    #[test]
    fn parses_integrity_properties_and_su_paths() {
        let props = parse_properties("[ro.debuggable]: [0]\n[ro.build.tags]: [release-keys]\n[persist.sys.locale]: [es-ES]\n[ro.boot.verifiedbootstate]: [green]\n");
        assert_eq!(props.len(), 3);
        assert_eq!(props["ro.build.tags"], "release-keys");
        assert_eq!(
            parse_su_paths(
                "/system/xbin/su\nls: /sbin/su: No such file or directory\n/system/bin/sh\n"
            ),
            vec!["/system/xbin/su"]
        );
    }

    fn package(id: &str, installer: Option<&str>, granted: &[&str]) -> Package {
        Package {
            id: id.into(),
            path: format!("/data/app/~~x==/{id}-1==/base.apk"),
            installer: installer.map(str::to_owned),
            sha256: None,
            system: false,
            granted: granted.iter().map(|g| g.to_string()).collect(),
            first_install: Some("2026-11-20 09:13:44".into()),
            uid: None,
            ..Default::default()
        }
    }
    fn inventory(packages: Vec<Package>) -> Inventory {
        Inventory {
            packages,
            packages_status: "completed".into(),
            behavior_status: "completed".into(),
            settings_status: "completed".into(),
            admins_status: "completed".into(),
            roles_status: "completed".into(),
            permissions_status: "completed".into(),
            app_ops_status: "completed".into(),
            integrity_status: "completed".into(),
            usage_status: "completed".into(),
            usage_now: Some("2026-12-10 11:34:00".into()),
            usage_since: Some("2026-01-01 23:59:59".into()),
            launchable: Some(vec![
                "com.whatsapp".into(),
                "com.example.notes".into(),
                "org.fdroid.kde".into(),
            ]),
            ..Default::default()
        }
    }

    #[test]
    fn reads_when_apps_were_last_on_screen_and_last_ran() {
        // Lines as an Android 16 phone prints them.
        let text = "#now 2026-12-10 11:34:47\n  timeRange=\"24/11/2026, 16:27\u{2009}\u{2013}\u{2009}10/12/2026, 11:34\" \n      package=com.nothing.camera totalTimeUsed=\"00:01\" lastTimeUsed=\"2026-11-24 19:59:37\" totalTimeVisible=\"00:04\" lastTimeVisible=\"2026-11-24 19:59:39\" lastTimeComponentUsed=\"2026-12-10 10:06:51\" totalTimeFS=\"00:00\" lastTimeFS=\"1970-01-01 00:00:00\" appLaunchCount=2 \n      package=com.google.android.networkstack.tethering totalTimeUsed=\"00:00\" lastTimeUsed=\"1970-01-01 00:00:00\" totalTimeVisible=\"00:00\" lastTimeVisible=\"1970-01-01 00:00:00\" lastTimeComponentUsed=\"1970-01-01 00:00:00\" \n      package=com.nothing.camera totalTimeUsed=\"00:00\" lastTimeVisible=\"2026-11-20 08:00:00\" lastTimeComponentUsed=\"2026-12-09 08:00:00\" \n      package=bad;id lastTimeVisible=\"2026-12-01 00:00:00\"\n";
        let (now, since, usage) = parse_usage(text);
        assert_eq!(now.as_deref(), Some("2026-12-10 11:34:47"));
        assert_eq!(since.as_deref(), Some("2026-11-24 23:59:59"));
        assert_eq!(
            usage,
            vec![
                Usage {
                    package: "com.google.android.networkstack.tethering".into(),
                    last_visible: None,
                    last_background: None,
                },
                Usage {
                    package: "com.nothing.camera".into(),
                    last_visible: Some("2026-11-24 19:59:39".into()),
                    last_background: Some("2026-12-10 10:06:51".into()),
                },
            ]
        );
        assert_eq!(parse_usage("#now 10/12/2026\n").0, None);
        // Day and month in either order: the later reading is kept.
        let since = |range: &str| range_start(&format!("  timeRange=\"{range}\u{2013}x\""));
        assert_eq!(
            since("03/04/2026, 4:27 PM").as_deref(),
            Some("2026-04-03 23:59:59")
        );
        assert_eq!(
            since("11/24/2026, 4:27 PM").as_deref(),
            Some("2026-11-24 23:59:59")
        );
        assert_eq!(
            since("2026-11-24 16:27").as_deref(),
            Some("2026-11-24 23:59:59")
        );
        assert_eq!(since("yesterday"), None);
        assert_eq!(
            days_between("2026-11-24 19:59:39", "2026-12-10 11:34:47"),
            Some(15)
        );
        assert_eq!(
            days_between("2024-02-28 00:00:00", "2024-03-01 00:00:00"),
            Some(2)
        );
        assert_eq!(
            days_between("2026-13-01 00:00:00", "2026-12-10 00:00:00"),
            None
        );
    }

    #[test]
    fn reads_the_holders_of_the_first_users_roles() {
        // As Android 16 prints them; a second user's roles are not read.
        let text = "ROLE STATE (dumpsys role):\n{\n  user_states={\n    user_id=0\n    roles=[\n      {\n        name=android.app.role.SMS\n        fallback_enabled=true\n        holders=com.google.android.apps.messaging\n      }\n      {\n        name=android.app.role.CALL_SCREENING\n        fallback_enabled=true\n      }\n      {\n        name=android.app.role.DIALER\n        holders=com.example.calls,bad;id\n      }\n      {\n        name=not.a.role\n        holders=com.example.other\n      }\n    ]\n    user_id=10\n    roles=[\n      {\n        name=android.app.role.DIALER\n        holders=com.second.user\n      }\n    ]\n";
        assert_eq!(
            parse_roles(text),
            BTreeMap::from([
                (
                    "android.app.role.DIALER".into(),
                    vec!["com.example.calls".to_string()]
                ),
                (
                    "android.app.role.SMS".into(),
                    vec!["com.google.android.apps.messaging".to_string()]
                ),
            ])
        );
    }

    #[test]
    fn an_app_that_takes_the_phones_calls_has_a_channel() {
        let grants = &["RECORD_AUDIO", "READ_CALL_LOG"];
        let mut inv = inventory(vec![
            // Installed from a file, no icon, and the phone's calls go to it.
            package(
                "com.calls.helper",
                Some("com.google.android.packageinstaller"),
                grants,
            ),
            // A store app that screens calls, with nothing else.
            package("com.whatsapp", Some("com.android.vending"), &[]),
        ]);
        inv.roles = BTreeMap::from([
            (
                "android.app.role.DIALER".into(),
                vec!["com.calls.helper".to_string()],
            ),
            (
                "android.app.role.CALL_SCREENING".into(),
                vec!["com.whatsapp".to_string()],
            ),
        ]);
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        let f = report
            .findings
            .iter()
            .find(|f| f.evidence.starts_with("com.calls.helper"))
            .unwrap();
        assert_eq!(f.rule, "enigm.behavior.android_spyware_profile");
        assert!(
            f.evidence
                .contains("default phone app (handles every call)"),
            "{}",
            f.evidence
        );
        assert!(report
            .findings
            .iter()
            .all(|f| !f.evidence.starts_with("com.whatsapp")));
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "android_behavior")
            .unwrap();
        assert!(
            check
                .detail
                .contains("default phone and call screening apps"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn reads_who_started_each_install() {
        // As Android 16 prints them, filtered on the phone.
        let text = "  Package [com.duckduckgo.mobile.android] (5d1c2a0):\n    initiatingPackageName=com.android.vending\n    firstInstallTime=2026-11-24 16:30:49\n  Package [com.sys.sync] (1):\n    initiatingPackageName=com.android.shell\n  Package [bad;id] (2):\n    initiatingPackageName=com.android.shell\n  Package [com.no.initiator] (3):\n    firstInstallTime=2026-11-24 16:30:49\n";
        let initiators = parse_initiators(text);
        assert_eq!(
            initiators,
            BTreeMap::from([
                (
                    "com.duckduckgo.mobile.android".into(),
                    "com.android.vending".into()
                ),
                ("com.sys.sync".into(), "com.android.shell".into()),
            ])
        );
    }

    const ACCESS: &[&str] = &["RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION"];
    /// The rule of the finding about `id`, if it has one.
    fn verdict_of(inv: &Inventory, id: &str) -> Option<String> {
        let mut report = Report::new("android", 1);
        analyze(inv, &mut report);
        report
            .findings
            .into_iter()
            .find(|f| f.subject.as_deref() == Some(&format!("app {id}")))
            .map(|f| f.rule)
    }
    const DETECTION: Option<&str> = Some("enigm.behavior.android_spyware_profile");

    #[test]
    fn opening_an_app_does_not_cover_what_it_recorded_unseen() {
        let ops = parse_app_ops("#op RECORD_AUDIO\n  Uid 10333:\n    Package com.a.notes:\n      RECORD_AUDIO (allow):\n        null=[\n          Access: [top-s] 2026-12-10 11:29:00.000 (-5m) duration=+1s\n          Access: [bg-s] 2026-12-10 10:29:00.000 (-1h5m) duration=+20m\n        ]\n");
        assert_eq!(ops.len(), 2);
        let mut inv = inventory(vec![package("com.a.notes", None, &["RECORD_AUDIO"])]);
        inv.app_ops = ops;
        assert_eq!(verdict_of(&inv, "com.a.notes").as_deref(), DETECTION);
        // On screen only: nothing out of sight.
        inv.app_ops.retain(|o| o.state.as_deref() == Some("top"));
        assert_ne!(verdict_of(&inv, "com.a.notes").as_deref(), DETECTION);
    }

    #[test]
    fn an_app_installed_only_in_another_space_does_not_hide() {
        let mut inv = inventory(vec![package("com.a.messenger", None, ACCESS)]);
        inv.packages[0].granted.push("READ_CONTACTS".into());
        assert_eq!(verdict_of(&inv, "com.a.messenger").as_deref(), DETECTION);
        inv.recorded = crate::android_integrity::parse_recorded(
            "  Package [com.a.messenger] (1):\n    codePath=/data/app/x\n    User 0: ceDataInode=0 installed=false hidden=false\n",
        );
        assert_ne!(verdict_of(&inv, "com.a.messenger").as_deref(), DETECTION);
    }

    #[test]
    fn naming_another_installer_does_not_change_where_an_app_came_from() {
        let with = |installer: &str, initiator: Option<&str>| {
            let mut inv = inventory(vec![Package {
                initiator: initiator.map(str::to_owned),
                ..package("com.a.sync", Some(installer), ACCESS)
            }]);
            inv.accessibility_services = vec!["com.a.sync/.S".into()];
            inv
        };
        // `adb install -i com.whatsapp`.
        let usb = with("com.whatsapp", Some("com.android.shell"));
        assert_eq!(verdict_of(&usb, "com.a.sync").as_deref(), DETECTION);
        // Installed by an app that came from an APK file itself.
        let mut dropper = with("com.update.player", Some("com.update.player"));
        dropper
            .packages
            .push(package("com.update.player", None, &[]));
        assert_eq!(verdict_of(&dropper, "com.a.sync").as_deref(), DETECTION);
        // By one from the store, such as a company's device manager.
        let mut manager = with("com.company.mdm", Some("com.company.mdm"));
        manager
            .packages
            .push(package("com.company.mdm", Some("com.android.vending"), &[]));
        assert_eq!(
            verdict_of(&manager, "com.a.sync").as_deref(),
            Some("enigm.heuristic.android_surveillance_capabilities")
        );
    }

    #[test]
    fn records_that_were_not_read_do_not_say_an_app_was_never_seen() {
        let mut inv = inventory(vec![package("com.a.battery", None, ACCESS)]);
        inv.launchable
            .as_mut()
            .unwrap()
            .push("com.a.battery".into());
        inv.accessibility_services = vec!["com.a.battery/.S".into()];
        inv.alarm_uptime = Some(4 * 86_400);
        inv.alarm_wakeups = vec![("com.a.battery".into(), 400)];
        assert_eq!(verdict_of(&inv, "com.a.battery").as_deref(), DETECTION);
        // Android 9: no app has a last time on screen.
        inv.usage_status = "unsupported".into();
        assert_ne!(verdict_of(&inv, "com.a.battery").as_deref(), DETECTION);
    }

    #[test]
    fn a_phone_that_lists_no_icons_did_not_answer() {
        assert_eq!(parse_launchable("No activities found\n"), None);
    }

    #[test]
    fn the_check_of_usb_installs_only_weighs_for_apps_installed_over_usb() {
        let mut inv = inventory(vec![package("com.a.reader", None, ACCESS)]);
        inv.launchable.as_mut().unwrap().push("com.a.reader".into());
        inv.accessibility_services = vec!["com.a.reader/.S".into()];
        inv.restricted_allowed = vec!["com.a.reader".into()];
        inv.hardening
            .verifier
            .insert("verifier_verify_adb_installs".into(), "0".into());
        assert_ne!(verdict_of(&inv, "com.a.reader").as_deref(), DETECTION);
        inv.packages[0].installer = Some("com.android.shell".into());
        assert_eq!(verdict_of(&inv, "com.a.reader").as_deref(), DETECTION);
    }

    #[test]
    fn a_store_named_as_installer_of_an_app_installed_over_usb_is_concealment() {
        let grants = &["RECORD_AUDIO", "ACCESS_FINE_LOCATION"];
        let with = |id: &str, initiator: &str| Package {
            initiator: Some(initiator.into()),
            ..package(id, Some("com.android.vending"), grants)
        };
        let mut inv = inventory(vec![
            // `adb install -i com.android.vending`: claims the Play Store.
            with("com.claims.store", "com.android.shell"),
            // Really from the Play Store.
            with("com.whatsapp", "com.android.vending"),
        ]);
        inv.notification_listeners = vec!["com.claims.store/.L".into()];
        inv.launchable
            .as_mut()
            .unwrap()
            .push("com.claims.store".into());
        assert!(inv.packages[0].store_claimed_over_usb());
        assert!(!inv.packages[0].from_store());
        assert!(crate::android::needs_certificate(&inv.packages[0]));
        assert!(inv.packages[1].from_store());
        assert_eq!(inv.trusted("com.claims.store"), Some(false));
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        let f = report
            .findings
            .iter()
            .find(|f| f.evidence.starts_with("com.claims.store"))
            .unwrap();
        assert_eq!(f.rule, "enigm.behavior.android_spyware_profile");
        assert!(f.evidence.contains("over USB (ADB)"), "{}", f.evidence);
        assert!(
            f.evidence.contains("name com.android.vending as installer"),
            "{}",
            f.evidence
        );
        assert!(report
            .findings
            .iter()
            .all(|f| !f.evidence.starts_with("com.whatsapp")));
        // Without special access or sensitive permissions it is still worth a look.
        let mut bare = inventory(vec![with("com.claims.store", "com.android.shell")]);
        bare.launchable
            .as_mut()
            .unwrap()
            .push("com.claims.store".into());
        bare.packages[0].granted.clear();
        let mut report = Report::new("android", 1);
        analyze(&bare, &mut report);
        assert_eq!(
            report.findings[0].rule,
            "enigm.heuristic.android_surveillance_capabilities"
        );
    }

    #[test]
    fn reads_how_often_each_app_woke_the_phone() {
        // As Android 16 prints them.
        let text = "  Runtime uptime (elapsed): +15d19h7m36s528ms\n  u0a170:com.google.android.gms +48s441ms running, 1289 wakeups:\n  1000:android +9m33s216ms running, 515 wakeups:\n  u0a99:bad;id +1s running, 3 wakeups:\n  u0a237:com.qti.ltebc +0ms running, 1 wakeups:\n";
        let (uptime, wakeups) = parse_alarm_wakeups(text);
        assert_eq!(uptime, Some(15 * 86400 + 19 * 3600 + 7 * 60 + 36));
        assert_eq!(
            wakeups,
            // `android`, the system itself, is not an app id.
            vec![
                ("com.google.android.gms".to_string(), 1289),
                ("com.qti.ltebc".to_string(), 1),
            ]
        );
    }

    #[test]
    fn waking_the_phone_hourly_unseen_counts_as_working_unseen() {
        let grants = &["RECORD_AUDIO", "ACCESS_FINE_LOCATION", "READ_SMS"];
        let mut inv = inventory(vec![
            package("com.sys.update.service", None, grants),
            package("com.quiet.update.service", None, grants),
        ]);
        let launchable = inv.launchable.as_mut().unwrap();
        launchable.extend([
            "com.sys.update.service".into(),
            "com.quiet.update.service".into(),
        ]);
        inv.notification_listeners = vec![
            "com.sys.update.service/.L".into(),
            "com.quiet.update.service/.L".into(),
        ];
        // No usage line for either; ten days of uptime.
        inv.alarm_uptime = Some(10 * 86400);
        inv.alarm_wakeups = vec![
            ("com.sys.update.service".into(), 960),
            ("com.quiet.update.service".into(), 30),
        ];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        let of = |id: &str| {
            report
                .findings
                .iter()
                .find(|f| f.evidence.starts_with(id))
                .unwrap()
        };
        let busy = of("com.sys.update.service");
        assert_eq!(busy.rule, "enigm.behavior.android_spyware_profile");
        assert!(
            busy.evidence.contains(
                "wakes the phone about 96 times a day but has never been on screen in the phone's usage records"
            ),
            "{}",
            busy.evidence
        );
        // Three times a day is not hourly work: only a review point.
        assert_eq!(
            of("com.quiet.update.service").rule,
            "enigm.heuristic.android_surveillance_capabilities"
        );
    }

    #[test]
    fn working_out_of_sight_under_a_system_name_conceals_like_a_hidden_icon() {
        let usage = |id: &str, visible: Option<&str>, ran: &str| Usage {
            package: id.into(),
            last_visible: visible.map(str::to_owned),
            last_background: Some(ran.into()),
        };
        let grants = &["RECORD_AUDIO", "ACCESS_FINE_LOCATION", "READ_SMS"];
        let mut inv = inventory(vec![
            // Keeps its icon, named like a system service, never on screen,
            // ran an hour ago, with notification access and sensitive grants.
            package("com.sys.update.service", None, grants),
            // The same app seen on screen yesterday: only a review point.
            package("com.other.update.service", None, grants),
            // A sync tool from its website: works unseen, but its name is not
            // a system service, so it stays a review point.
            package("org.kde.kdeconnect_tp", None, grants),
        ]);
        let launchable = inv.launchable.as_mut().unwrap();
        launchable.extend([
            "com.sys.update.service".into(),
            "com.other.update.service".into(),
            "org.kde.kdeconnect_tp".into(),
        ]);
        inv.notification_listeners = vec![
            "com.sys.update.service/.L".into(),
            "com.other.update.service/.L".into(),
            "org.kde.kdeconnect_tp/.L".into(),
        ];
        inv.usage = vec![
            usage("com.sys.update.service", None, "2026-12-10 10:30:00"),
            usage(
                "com.other.update.service",
                Some("2026-12-09 20:00:00"),
                "2026-12-10 10:30:00",
            ),
            usage(
                "org.kde.kdeconnect_tp",
                Some("2026-10-01 20:00:00"),
                "2026-12-10 10:30:00",
            ),
        ];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        let rule = |id: &str| {
            report
                .findings
                .iter()
                .find(|f| f.evidence.starts_with(id))
                .map(|f| f.rule.as_str())
        };
        assert_eq!(
            rule("com.sys.update.service"),
            Some("enigm.behavior.android_spyware_profile")
        );
        assert_eq!(
            rule("com.other.update.service"),
            Some("enigm.heuristic.android_surveillance_capabilities")
        );
        assert_eq!(
            rule("org.kde.kdeconnect_tp"),
            Some("enigm.heuristic.android_surveillance_capabilities")
        );
        let unseen = report
            .findings
            .iter()
            .find(|f| f.evidence.starts_with("com.sys"))
            .unwrap();
        assert!(
            unseen.evidence.contains("never been on screen"),
            "{}",
            unseen.evidence
        );
        let kde = report
            .findings
            .iter()
            .find(|f| f.evidence.starts_with("org.kde"))
            .unwrap();
        assert!(
            kde.evidence.contains("not been on screen for 69 days"),
            "{}",
            kde.evidence
        );
        // Usage that is old, or a phone whose statistics were not read, adds nothing.
        let mut stale = inv.clone();
        stale.usage[0].last_background = Some("2026-12-01 10:30:00".into());
        let mut report = Report::new("android", 1);
        analyze(&stale, &mut report);
        assert!(report
            .findings
            .iter()
            .all(|f| f.rule != "enigm.behavior.android_spyware_profile"));
        // Records that started over a few days ago cover too little.
        let mut fresh = inv.clone();
        fresh.usage_since = Some("2026-12-05 23:59:59".into());
        let mut report = Report::new("android", 1);
        analyze(&fresh, &mut report);
        assert!(report
            .findings
            .iter()
            .all(|f| f.rule != "enigm.behavior.android_spyware_profile"));
        let mut unread = inv;
        unread.usage_now = None;
        let mut report = Report::new("android", 1);
        analyze(&unread, &mut report);
        assert!(report
            .findings
            .iter()
            .all(|f| f.rule != "enigm.behavior.android_spyware_profile"));
    }

    #[test]
    fn recording_the_screen_out_of_sight_weighs_and_overlays_only_add_to_other_signs() {
        let op = |package: &str, op: &str, state: &str| AppOp {
            package: package.into(),
            op: op.into(),
            seconds_ago: 3600,
            state: Some(state.into()),
        };
        // Hidden, from an APK, recording the screen while not on screen.
        let mut inv = inventory(vec![package(
            "com.system.sync.helper",
            None,
            &["RECORD_AUDIO"],
        )]);
        inv.app_ops = vec![op("com.system.sync.helper", "PROJECT_MEDIA", "fgsvc")];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert_eq!(
            report.findings[0].rule,
            "enigm.behavior.android_spyware_profile"
        );
        assert!(report.findings[0]
            .evidence
            .contains("recorded the screen while not on screen 1 h ago"));
        // A chat app from the store drawing bubbles over other apps: nothing.
        let mut inv = inventory(vec![package(
            "com.example.chat",
            Some("com.android.vending"),
            &["RECORD_AUDIO", "CAMERA"],
        )]);
        inv.launchable = Some(vec!["com.example.chat".into()]);
        inv.app_ops = vec![op("com.example.chat", "SYSTEM_ALERT_WINDOW", "top")];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
    #[test]
    fn hidden_sideloaded_app_with_special_access_is_spyware_behaviour() {
        let mut inv = inventory(vec![
            package(
                "com.android.core.mngr",
                None,
                &["RECORD_AUDIO", "ACCESS_FINE_LOCATION", "READ_SMS"],
            ),
            package(
                "com.whatsapp",
                Some("com.android.vending"),
                &["RECORD_AUDIO", "CAMERA", "READ_CONTACTS"],
            ),
            package("com.example.notes", None, &[]),
        ]);
        inv.accessibility_services = vec!["com.android.core.mngr/.Acc".into()];
        inv.notification_listeners = vec![
            "com.android.core.mngr/.Notif".into(),
            "com.whatsapp/.Notif".into(),
        ];
        inv.device_admins = vec!["com.android.core.mngr/.Admin".into()];
        let mut report = Report::new("android", 1);
        let reported = analyze(&inv, &mut report);
        assert_eq!(
            reported.into_iter().collect::<Vec<_>>(),
            vec!["com.android.core.mngr"]
        );
        let f = &report.findings[0];
        assert_eq!(f.rule, "enigm.behavior.android_spyware_profile");
        assert_eq!(f.severity, "high");
        for fact in [
            "APK file",
            "no icon",
            "imitates",
            "accessibility",
            "notification access",
            "device administrator",
            "microphone",
            "SMS",
        ] {
            assert!(f.evidence.contains(fact), "{fact}: {}", f.evidence);
        }
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "android_behavior")
            .unwrap();
        assert_eq!(check.status, "completed");
        assert!(check.detail.contains("1 matched the spyware profile"));
    }
    #[test]
    fn recognisable_tools_and_store_apps_are_review_points_or_nothing() {
        let mut inv = inventory(vec![
            // Visible, from F-Droid (a curated store, like Google Play), with
            // notification access: not reported.
            package(
                "org.fdroid.kde",
                Some("org.fdroid.fdroid"),
                &["READ_SMS", "READ_CONTACTS", "READ_CALL_LOG"],
            ),
            // Google services installed by hand on a phone without them.
            package(
                "com.google.android.gms",
                None,
                &[
                    "RECORD_AUDIO",
                    "ACCESS_FINE_LOCATION",
                    "READ_CONTACTS",
                    "CAMERA",
                ],
            ),
            // Store app with two special accesses: not reported.
            package(
                "com.whatsapp",
                Some("com.android.vending"),
                &["RECORD_AUDIO"],
            ),
        ]);
        inv.notification_listeners = vec!["org.fdroid.kde/.N".into(), "com.whatsapp/.N".into()];
        inv.accessibility_services = vec!["com.whatsapp/.A".into()];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report
            .findings
            .iter()
            .all(|f| f.rule.starts_with("enigm.heuristic.")));
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(!report.findings.iter().any(
            |f| f.evidence.starts_with("com.whatsapp") || f.evidence.starts_with("org.fdroid")
        ));
    }
    #[test]
    fn background_microphone_use_counts_only_when_recent_and_off_screen() {
        let mut inv = inventory(vec![package("com.sync.service", None, &["RECORD_AUDIO"])]);
        inv.app_ops = vec![AppOp {
            package: "com.sync.service".into(),
            op: "RECORD_AUDIO".into(),
            seconds_ago: 7200,
            state: Some("fgsvc".into()),
        }];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert_eq!(
            report.findings[0].rule,
            "enigm.behavior.android_spyware_profile"
        );
        assert!(report.findings[0]
            .evidence
            .contains("used the microphone while not on screen 2 h ago"));
        // On screen, or a month ago: not background use.
        for (state, ago) in [("top", 7200), ("fgsvc", 40 * 86400)] {
            let mut inv = inventory(vec![package("com.sync.service", None, &["RECORD_AUDIO"])]);
            inv.app_ops = vec![AppOp {
                package: "com.sync.service".into(),
                op: "RECORD_AUDIO".into(),
                seconds_ago: ago,
                state: Some(state.into()),
            }];
            let mut report = Report::new("android", 1);
            analyze(&inv, &mut report);
            assert!(report
                .findings
                .iter()
                .all(|f| f.rule != "enigm.behavior.android_spyware_profile"));
        }
    }
    #[test]
    fn hidden_app_installed_over_usb_with_one_special_access_is_spyware_behaviour() {
        let mut inv = inventory(vec![
            package("com.police.agent", Some("com.android.shell"), &[]),
            // Same access from an APK file: a review point, as before.
            package("com.other.agent", None, &[]),
        ]);
        inv.accessibility_services = vec![
            "com.police.agent/.Acc".into(),
            "com.other.agent/.Acc".into(),
        ];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        let usb = report
            .findings
            .iter()
            .find(|f| f.evidence.starts_with("com.police.agent"))
            .unwrap();
        assert_eq!(usb.rule, "enigm.behavior.android_spyware_profile");
        assert!(usb
            .evidence
            .contains("installed from a computer over USB (ADB), not from an app store"));
        let apk = report
            .findings
            .iter()
            .find(|f| f.evidence.starts_with("com.other.agent"))
            .unwrap();
        assert_eq!(
            apk.rule,
            "enigm.heuristic.android_surveillance_capabilities"
        );
    }
    #[test]
    fn background_location_weighs_only_for_an_app_that_hides() {
        let ops = |id: &str| -> Vec<AppOp> {
            ["FINE_LOCATION", "COARSE_LOCATION"]
                .iter()
                .zip([7200, 600])
                .map(|(op, seconds_ago)| AppOp {
                    package: id.into(),
                    op: op.to_string(),
                    seconds_ago,
                    state: Some("bg".into()),
                })
                .collect()
        };
        // A navigation app from an APK file, with its icon: nothing to review.
        let mut inv = inventory(vec![package(
            "com.example.notes",
            None,
            &["ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"],
        )]);
        inv.app_ops = ops("com.example.notes");
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report.findings.is_empty());
        // The same with its icon hidden: how stalkerware follows someone.
        let mut inv = inventory(vec![package(
            "com.hidden.locator",
            None,
            &["ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"],
        )]);
        inv.app_ops = ops("com.hidden.locator");
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        let f = &report.findings[0];
        assert_eq!(f.rule, "enigm.behavior.android_spyware_profile");
        assert_eq!(
            f.evidence
                .matches("used location while not on screen")
                .count(),
            1
        );
        assert!(f
            .evidence
            .contains("used location while not on screen 10 min ago"));
    }
    #[test]
    fn genuine_google_and_huawei_apps_from_an_apk_do_not_imitate_the_system() {
        // Huawei Health on another phone, for a Huawei watch: notifications,
        // contacts and call log, with its icon.
        let mut inv = inventory(vec![package(
            "com.huawei.health",
            None,
            &["READ_CONTACTS", "READ_CALL_LOG", "ACCESS_FINE_LOCATION"],
        )]);
        inv.launchable
            .as_mut()
            .unwrap()
            .push("com.huawei.health".into());
        inv.notification_listeners = vec!["com.huawei.health/.N".into()];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report
            .findings
            .iter()
            .all(|f| f.rule != "enigm.behavior.android_spyware_profile"
                && !f.evidence.contains("imitates")));
        // A made-up name in a manufacturer's namespace still imitates one.
        let mut inv = inventory(vec![package(
            "com.huawei.system.update",
            None,
            &["READ_CONTACTS", "READ_CALL_LOG"],
        )]);
        inv.notification_listeners = vec!["com.huawei.system.update/.N".into()];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert_eq!(
            report.findings[0].rule,
            "enigm.behavior.android_spyware_profile"
        );
    }
    #[test]
    fn unknown_launcher_never_claims_hidden_icons_and_missing_sources_reduce_coverage() {
        let mut inv = inventory(vec![package(
            "com.evil.spy",
            None,
            &["RECORD_AUDIO", "ACCESS_FINE_LOCATION"],
        )]);
        inv.launchable = None;
        inv.app_ops_status = "unsupported".into();
        inv.accessibility_services = vec!["com.evil.spy/.Acc".into()];
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert_eq!(
            report.findings[0].rule,
            "enigm.heuristic.android_surveillance_capabilities"
        );
        assert!(!report.findings[0].evidence.contains("no icon"));
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "android_behavior")
            .unwrap();
        assert_eq!(check.status, "skipped");
        assert!(check.detail.contains(
            "Not available on this phone: launcher icons, recent microphone, camera and location use"
        ));
    }
    #[test]
    fn integrity_reports_root_and_permissive_selinux_but_not_a_stock_phone() {
        let mut inv = inventory(vec![]);
        inv.properties = parse_properties("[ro.debuggable]: [0]\n[ro.build.tags]: [release-keys]\n[ro.boot.verifiedbootstate]: [green]\n");
        inv.selinux = Some("Enforcing".into());
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report.findings.is_empty());
        inv.su_paths = vec!["/system/xbin/su".into()];
        inv.selinux = Some("Permissive".into());
        inv.properties
            .insert("ro.boot.verifiedbootstate".into(), "orange".into());
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        let f = &report.findings[0];
        assert_eq!(f.rule, "enigm.heuristic.android_system_integrity");
        assert_eq!(f.severity, "high");
        assert!(
            f.evidence.contains("/system/xbin/su")
                && f.evidence.contains("SELinux")
                && f.evidence.contains("bootloader")
        );
    }
    #[test]
    fn old_inventories_without_behaviour_data_add_nothing() {
        let mut inv = inventory(vec![package("com.evil.spy", None, &["RECORD_AUDIO"])]);
        inv.behavior_status = String::new();
        let mut report = Report::new("android", 1);
        assert!(analyze(&inv, &mut report).is_empty());
        assert!(report.findings.is_empty() && report.checks.is_empty());
    }
    #[test]
    fn a_manufacturers_app_installed_by_that_manufacturer_is_not_an_imitation() {
        for (id, installer) in [
            ("com.samsung.android.app.notes", "com.sec.android.easyMover"),
            ("com.miui.notes", "com.xiaomi.discover"),
        ] {
            let inv = inventory(vec![package(id, Some(installer), &["READ_CONTACTS"])]);
            let mut report = Report::new("android", 1);
            analyze(&inv, &mut report);
            assert!(
                report
                    .findings
                    .iter()
                    .all(|f| !f.evidence.contains("imitates")),
                "{id}"
            );
        }
        // Another vendor's installer, or an APK file, does not vouch for it.
        let inv = inventory(vec![package(
            "com.samsung.android.app.notes",
            Some("com.xiaomi.discover"),
            &["READ_CONTACTS"],
        )]);
        let mut report = Report::new("android", 1);
        analyze(&inv, &mut report);
        assert!(report
            .findings
            .iter()
            .any(|f| f.evidence.contains("imitates")));
    }
}
