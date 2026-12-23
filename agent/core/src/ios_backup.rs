//! Traces in the iPhone backup that follow from how spyware has worked,
//! read from MVT's extraction of the backup, the backup's files and the
//! phone's crash reports. None needs a published indicator:
//!
//! - **Disguised program names.** Pegasus named its programs like iOS's own
//!   with a letter changed (`launchafd` for `launchd`, `CommsCenterRootHelper`
//!   for `CommCenterRootHelper`), and Operation Triangulation ran as
//!   `BackupAgent`, a program iOS no longer has. Programs that used the
//!   network are listed in `DataUsage.sqlite`; those that iOS does not
//!   attribute to any service and that are named like an iOS program without
//!   being one are reported (Amnesty International 2021, Kaspersky 2023).
//! - **Messages cleared after a crash.** Zero-click attacks delete the
//!   message that carried them: the attachment folders of Messages are
//!   emptied seconds after a crash of the service that read it, or just
//!   before an unknown program uses the network (Kaspersky's Triangulation,
//!   iVerify's NICKNAME, 2025).
//! - **Disguised attachments.** FORCEDENTRY sent PDF files named `.gif`, so
//!   that the image decoder opened them; BLASTPASS sent a Wallet pass
//!   holding a WebP image. A document named as a GIF image, or a pass with
//!   a WebP image, is how such exploits are packed (Citizen Lab 2021, 2023).
use crate::{
    ios_diagnostics::{finding, is_folder, parse_crash_report, read_bounded},
    model::{bounded, Finding, Report},
};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime, PrimitiveDateTime};

// MVT's records of a full 2 TB iPhone: one per backup file, about 6 million.
const MAX_JSON: u64 = 4 * 1024 * 1024 * 1024;
const MAX_RECORDS: usize = 10_000_000;
/// Values kept across all records: room for every record at its usual size,
/// so the budget grows with the record limit.
const MAX_RETAINED_NODES: usize = MAX_RECORDS * 32;
const MAX_RECORD_NODES: usize = 20_000;
const MAX_RECORD_STRING_BYTES: usize = 1024 * 1024;
const MAX_REPORTS: usize = 3000;
const BUILT_IN: &str = include_str!("ios_programs.txt");
/// The file, in the diagnostics folder, of the programs this iPhone ran from
/// its system volume, written by `ios_diagnostics`.
pub const SEEN_PROGRAMS: &str = "system-programs.txt";

/// The names of iOS's own programs: those iOS has shipped (`ios_programs.txt`,
/// from real iPhones), and those this iPhone ran from its system volume.
pub struct Programs {
    names: BTreeSet<String>,
}
impl Programs {
    pub fn load(diagnostics: Option<&Path>) -> Self {
        let mut names: BTreeSet<String> = BUILT_IN.lines().map(str::to_owned).collect();
        if let Some(seen) = diagnostics.and_then(|d| read_bounded(&d.join(SEEN_PROGRAMS), 4 << 20))
        {
            names.extend(seen.lines().take(20_000).map(|l| bounded(l, 200)));
        }
        names.retain(|n| !n.is_empty());
        Self { names }
    }
    pub fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }
    /// The iOS program `name` is made to look like: one that differs from it
    /// by one or two letters (added, removed, changed or swapped), when `name`
    /// itself is no iOS program. Names that differ only in digits, or only by
    /// a prefix of up to three letters (Apple names families so:
    /// `transparencyd`, `swtransparencyd`), are not taken for imitations.
    pub fn imitated(&self, name: &str) -> Option<&str> {
        if self.contains(name) || name.chars().count() < 5 || name.chars().count() > 80 {
            return None;
        }
        let allowed = if name.chars().count() < 8 { 1 } else { 2 };
        self.names
            .iter()
            .filter(|real| real.chars().count() >= 5)
            .filter(|real| real.chars().count().abs_diff(name.chars().count()) <= allowed)
            .filter(|real| !digits_only(name, real) && !family(name, real))
            .find(|real| distance(name, real, allowed) <= allowed)
            .map(String::as_str)
    }
}
/// Both carry a number and only the numbers differ (`Diagnostic-2532`).
fn digits_only(a: &str, b: &str) -> bool {
    let strip = |s: &str| {
        s.chars()
            .filter(|c| !c.is_ascii_digit())
            .collect::<String>()
    };
    let numbered = |s: &str| s.chars().any(|c| c.is_ascii_digit());
    numbered(a) && numbered(b) && strip(a) == strip(b)
}
fn family(a: &str, b: &str) -> bool {
    let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
    long.len() - short.len() <= 3
        && long.ends_with(short)
        && long[..long.len() - short.len()]
            .bytes()
            .all(|c| c.is_ascii_lowercase())
}
/// Edit distance with swaps of neighbours (optimal string alignment), given
/// up once it exceeds `limit`.
fn distance(a: &str, b: &str, limit: usize) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut rows = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in rows.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in rows[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        let mut best = usize::MAX;
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut value = (rows[i - 1][j] + 1)
                .min(rows[i][j - 1] + 1)
                .min(rows[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                value = value.min(rows[i - 2][j - 2] + 1);
            }
            rows[i][j] = value;
            best = best.min(value);
        }
        if best > limit {
            return limit + 1;
        }
    }
    rows[a.len()][b.len()]
}

#[derive(Deserialize)]
struct DataUsage {
    #[serde(default)]
    proc_name: Option<String>,
    #[serde(default)]
    bundle_id: Option<String>,
    #[serde(default)]
    first_isodate: Option<String>,
    #[serde(default)]
    isodate: Option<String>,
    #[serde(default)]
    live_isodate: Option<String>,
    #[serde(default)]
    wifi_in: Option<f64>,
    #[serde(default)]
    wifi_out: Option<f64>,
    #[serde(default)]
    wwan_in: Option<f64>,
    #[serde(default)]
    wwan_out: Option<f64>,
}
#[derive(Deserialize)]
struct ManifestEntry {
    #[serde(default)]
    file_id: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    relative_path: Option<String>,
    #[serde(default)]
    flags: Option<u64>,
    #[serde(default)]
    modified: Option<String>,
}
#[derive(Deserialize)]
struct Attachment {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    isodate: Option<String>,
}

fn read<T: for<'de> Deserialize<'de>>(dir: &Path, name: &str) -> Vec<T> {
    let path = dir.join(name);
    // Records that do not have the expected shape are skipped one by one.
    crate::bounded_json::read_array(
        &path,
        crate::bounded_json::Limits {
            max_file_bytes: MAX_JSON,
            max_records: MAX_RECORDS,
            max_retained_nodes: MAX_RETAINED_NODES,
            max_retained_string_bytes: MAX_JSON as usize,
            max_record_nodes: MAX_RECORD_NODES,
            max_record_string_bytes: MAX_RECORD_STRING_BYTES,
        },
        crate::bounded_json::InvalidRecord::Skip,
    )
    .unwrap_or_default()
}
/// MVT's dates (`2022-09-13 10:04:54.000000`, UTC) and RFC 3339 dates, in
/// seconds since 1970.
fn seconds(value: &str) -> Option<i64> {
    if let Ok(t) = OffsetDateTime::parse(value, &Rfc3339) {
        return Some(t.unix_timestamp());
    }
    let (date, clock) = value.trim().split_once(' ')?;
    let mut d = date.splitn(3, '-').map(|p| p.parse::<i32>().ok());
    let (year, month, day) = (d.next()??, d.next()??, d.next()??);
    let clock = clock.split('.').next()?;
    let mut c = clock.splitn(3, ':').map(|p| p.parse::<u8>().ok());
    let (hour, minute, second) = (c.next()??, c.next()??, c.next()??);
    let date = time::Date::from_calendar_date(
        year,
        time::Month::try_from(u8::try_from(month).ok()?).ok()?,
        u8::try_from(day).ok()?,
    )
    .ok()?;
    let clock = time::Time::from_hms(hour, minute, second).ok()?;
    Some(
        PrimitiveDateTime::new(date, clock)
            .assume_utc()
            .unix_timestamp(),
    )
}
/// Bytes as the report shows them: `12 KB`, `3.2 MB`.
fn amount(bytes: f64) -> String {
    if bytes < 1_000_000.0 {
        format!("{:.0} KB", (bytes / 1000.0).ceil())
    } else {
        format!("{:.1} MB", bytes / 1_000_000.0)
    }
}
fn rfc3339(unix: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()?
        .format(&Rfc3339)
        .ok()
}
/// Services that receive and process Messages and their attachments.
fn messages_service(name: &str) -> bool {
    name.contains("BlastDoor")
        || [
            "imagent",
            "IMTranscoderAgent",
            "IMTransferAgent",
            "IMDPersistenceAgent",
            "MessagesBlastDoorService",
        ]
        .contains(&name)
}

/// One program that used the network, by name, over all its records.
#[derive(Default)]
struct Usage {
    first: Option<i64>,
    last: Option<i64>,
    bytes: f64,
    times: Vec<i64>,
}

/// An iPhone backup stores each file under the hash of its name
/// (`d7/d739edd2…`). Findings that point at such a file are given the app's
/// domain and the file's real path from the backup's index instead
/// (`AppDomain-com.example.app/Library/…`), so the report says whose it is.
fn name_backup_files(manifest: &[ManifestEntry], report: &mut Report) {
    let names: BTreeMap<&str, String> = manifest
        .iter()
        .filter_map(|e| {
            let id = e.file_id.as_deref()?;
            let path = e.relative_path.as_deref()?;
            Some((
                id,
                bounded(&format!("{}/{path}", e.domain.as_deref()?), 400),
            ))
        })
        .collect();
    if names.is_empty() {
        return;
    }
    for finding in report.findings.iter_mut() {
        let Some((place, rest)) = finding.evidence.split_once(": ") else {
            continue;
        };
        let mut parts = place.rsplit(['/', '\\']);
        let (Some(file), Some(folder)) = (parts.next(), parts.next()) else {
            continue;
        };
        let hashed = file.len() == 40
            && file.bytes().all(|b| b.is_ascii_hexdigit())
            && folder.len() == 2
            && file.starts_with(folder);
        if let Some(name) = names.get(file).filter(|_| hashed) {
            finding.evidence = format!("{name}: {rest}");
        }
    }
    // Where each indicator was seen, by name: only written about, when every
    // place is what people write and read in their apps. Only the websites
    // and servers of stalkerware sold to the public, which people look up and
    // talk about: a link of mercenary spyware arrives in a message to infect
    // the phone, so a message that holds one stays a detection.
    let mut mentioned = Vec::new();
    for finding in &report.findings {
        let Some(places) = report.places.get(&finding.id) else {
            continue;
        };
        let named: Option<Vec<&String>> = places
            .iter()
            .map(|place| {
                let file = place.rsplit(['/', '\\']).next()?;
                names.get(file)
            })
            .collect();
        if named.is_some_and(|named| !named.is_empty() && named.iter().all(|n| app_content(n)))
            && written_indicator(&finding.category)
            && finding.evidence.ends_with("(stalkerware)")
        {
            mentioned.push(finding.id.clone());
        }
    }
    for finding in report
        .findings
        .iter_mut()
        .filter(|f| mentioned.contains(&f.id))
    {
        mention(finding);
    }
}
/// What a person writes or reads in an app, rather than a setting or a trace
/// of what the phone did: the files of apps (conversations, notes, pages
/// kept in a cache, documents), outside their settings, and what Messages
/// received. Settings of an app (`Library/Preferences`) and the system's own
/// domains are traces of use.
fn app_content(name: &str) -> bool {
    let Some((domain, path)) = name.split_once('/') else {
        return false;
    };
    (domain.starts_with("AppDomain") && !path.starts_with("Library/Preferences/"))
        || domain == "MediaDomain"
}
/// Indicators that text can name: a domain, an address or an email.
fn written_indicator(category: &str) -> bool {
    [
        "known_domain_indicator",
        "known_ip_indicator",
        "known_email_indicator",
        "historical_domain_indicator",
        "historical_ip_indicator",
    ]
    .contains(&category)
}
/// An indicator found only in what people write and read: a point to review.
fn mention(finding: &mut Finding) {
    finding.category = "mentioned_indicator".into();
    finding.severity = "low".into();
    finding.confidence = "low".into();
    finding.limitations.insert(0, MENTION_LIMITATION.into());
    finding.recommendation = MENTION_RECOMMENDATION.into();
}
/// Why a stalkerware address only written about is a point to review.
pub const MENTION_LIMITATION: &str = "Review point: the name appears only in what was written or read in an app (a conversation, a note, a page kept in a cache, a document or something received), not in a setting or a connection. Someone may have read or asked about it; spyware leaves its addresses in settings, connections and the system's records, which were checked separately.";
pub const MENTION_RECOMMENDATION: &str = "If you do not remember reading or writing about it, keep the report and ask an expert to review the phone.";
pub fn analyze(mvt: &Path, backup: &Path, diagnostics: &Path, report: &mut Report) {
    let diagnostics = Some(diagnostics).filter(|dir| is_folder(dir));
    let programs = Programs::load(diagnostics);
    let crashed = diagnostics.map(crash_times).unwrap_or_default();
    let usage: Vec<DataUsage> = read(mvt, "datausage.json");
    let manifest: Vec<ManifestEntry> = read(mvt, "manifest.json");
    name_backup_files(&manifest, report);
    let attachments: Vec<Attachment> = read(mvt, "sms_attachments.json");
    let unattributed = unattributed(&usage);
    let mut signs = disguised_programs(&unattributed, &programs, report);
    let messages = messages_entries(&manifest);
    let emptied = emptied_folders(&messages);
    let unknown: Vec<(i64, &str)> = unattributed
        .iter()
        .filter(|(name, _)| !programs.contains(name))
        .flat_map(|(name, u)| u.times.iter().map(move |t| (*t, name.as_str())))
        .collect();
    signs += cleared_messages(&emptied, &crashed, &unknown, report);
    signs += packed_attachments(&attachments, &messages, backup, report);
    // A file that is there and could not be read is a gap, not an absence.
    let unread: Vec<&str> = [
        (
            "datausage.json",
            usage.is_empty(),
            "the network use of programs",
        ),
        (
            "manifest.json",
            manifest.is_empty(),
            "the backup's list of files",
        ),
        (
            "sms_attachments.json",
            attachments.is_empty(),
            "the attachments of messages",
        ),
    ]
    .into_iter()
    .filter(|(file, empty, _)| {
        // MVT writes an empty list as `[]`.
        *empty && std::fs::metadata(mvt.join(file)).is_ok_and(|m| m.len() > 16)
    })
    .map(|(_, _, what)| what)
    .collect();
    let gap = if unread.is_empty() {
        String::new()
    } else {
        format!(" Could not be read: {}.", unread.join(", "))
    };
    if !usage.is_empty() || !manifest.is_empty() || !unread.is_empty() {
        report.check(
            "ios_backup_traces",
            if unread.is_empty() {
                "completed"
            } else {
                "failed"
            },
            &format!(
                "{} programs that used the network checked for names imitating iOS programs; {} attachment folders of Messages checked for being emptied next to a crash of the messages service or the network use of an unknown program; {} attachments checked for documents disguised as images and Wallet passes holding WebP images. {signs} sign(s) of how spyware has worked.{gap}",
                unattributed.len(),
                emptied.len(),
                attachments.len()
            ),
        );
    }
}

fn room(report: &Report) -> bool {
    report.findings.len() < 500
}
/// The program a row of data usage is about, unless iOS attributes it to a
/// service (`IMTransferAgent/com.apple.datausage.messages`) or MVT marks it.
fn unattributed_name(row: &DataUsage) -> Option<&str> {
    if row
        .bundle_id
        .as_deref()
        .is_some_and(|b| !b.trim().is_empty())
    {
        return None;
    }
    row.proc_name
        .as_deref()
        .and_then(|n| n.split('/').next())
        .map(str::trim)
        .filter(|n| !n.is_empty() && !n.starts_with("MANIPULATED") && !n.starts_with("MISSING"))
        // iOS 26 writes an identifier where earlier versions wrote the name
        // (`1FB47783-…/com.apple.camera`): it names no program.
        .filter(|n| !crate::ios_diagnostics::is_uuid(n))
}
/// Programs iOS attributes to no service, by name, with when they used the
/// network and how much.
fn unattributed(usage: &[DataUsage]) -> BTreeMap<String, Usage> {
    let mut out: BTreeMap<String, Usage> = BTreeMap::new();
    for row in usage {
        let Some(name) = unattributed_name(row) else {
            continue;
        };
        if out.len() >= 5000 && !out.contains_key(name) {
            continue;
        }
        let entry = out.entry(bounded(name, 200)).or_default();
        let times = [&row.first_isodate, &row.isodate, &row.live_isodate]
            .into_iter()
            .flatten()
            .filter_map(|w| seconds(w));
        for when in times {
            entry.first = Some(entry.first.map_or(when, |f| f.min(when)));
            entry.last = Some(entry.last.map_or(when, |l| l.max(when)));
            if entry.times.len() < 200 {
                entry.times.push(when);
            }
        }
        entry.bytes += [row.wifi_in, row.wifi_out, row.wwan_in, row.wwan_out]
            .into_iter()
            .flatten()
            .filter(|b| b.is_finite() && *b > 0.0)
            .sum::<f64>();
    }
    out
}
/// Programs named like an iOS program without being one.
fn disguised_programs(
    unattributed: &BTreeMap<String, Usage>,
    programs: &Programs,
    report: &mut Report,
) -> usize {
    let mut signs = 0;
    for (name, seen) in unattributed {
        let Some(real) = programs.imitated(name) else {
            continue;
        };
        if !room(report) {
            break;
        }
        let span = match (seen.first.and_then(rfc3339), seen.last.and_then(rfc3339)) {
            (Some(a), Some(b)) if a == b => format!(" on {a}"),
            (Some(a), Some(b)) => format!(" from {a} to {b}"),
            _ => String::new(),
        };
        signs += 1;
        let mut item = finding(
            "enigm.heuristic.ios_disguised_program",
            "ios_disguised_program",
            "medium",
            "medium",
            &format!(
                "{name}: a program that used the network{span}, attributed by iOS to no service, is named like the iOS program {real}, and no iOS program has its name ({})",
                amount(seen.bytes)
            ),
            seen.last.and_then(rfc3339),
            "Review point: Pegasus named its programs like iOS's own with a letter changed, and Operation Triangulation ran as BackupAgent, a program iOS no longer has. A program of an older iOS version can also be named like a current one.",
            "If you do not recognise this program, keep the report and ask an expert to review the phone before resetting or updating it, which would erase the traces they look for.",
        );
        item.subject = Some(bounded(&format!("process {name}"), 300));
        report.findings.push(item);
    }
    signs
}
const ATTACHMENTS: &str = "Library/SMS/Attachments/";
/// The backup's entries under the attachment folders of Messages.
fn messages_entries(manifest: &[ManifestEntry]) -> Vec<&ManifestEntry> {
    manifest
        .iter()
        .filter(|e| e.domain.as_deref() == Some("MediaDomain"))
        .filter(|e| {
            e.relative_path
                .as_deref()
                .is_some_and(|p| p.starts_with(ATTACHMENTS))
        })
        .collect()
}
/// Attachment folders (the two levels Messages creates) that hold nothing,
/// with when they last changed.
fn emptied_folders<'a>(messages: &[&'a ManifestEntry]) -> Vec<(i64, &'a str)> {
    let occupied: BTreeSet<&str> = messages
        .iter()
        .filter(|e| e.flags != Some(2))
        .filter_map(|e| e.relative_path.as_deref())
        .flat_map(|p| {
            // Every folder above a file holds something.
            p.char_indices()
                .filter(|(_, c)| *c == '/')
                .map(move |(at, _)| &p[..at])
        })
        .collect();
    messages
        .iter()
        .filter(|e| e.flags == Some(2))
        .filter_map(|e| {
            let path = e.relative_path.as_deref()?;
            let shallow = path[ATTACHMENTS.len()..].split('/').count() <= 2;
            let when = seconds(e.modified.as_deref()?)?;
            (shallow && !occupied.contains(path)).then_some((when, path))
        })
        .collect()
}
/// What happened next to the emptying of a folder at `modified`: a crash of
/// a messages service just before, an unknown program's network use.
fn causes(modified: i64, crashes: &[(i64, String)], unknown: &[(i64, &str)]) -> BTreeSet<String> {
    let after_crash = crashes
        .iter()
        .filter(|(at, _)| modified >= at - 10 && modified <= at + 180)
        .map(|(_, name)| format!("{name}, which reads Messages, crashed just before"));
    let near_unknown = unknown
        .iter()
        .filter(|(at, _)| *at >= modified - 30 && *at <= modified + 300)
        .map(|(at, name)| {
            format!(
                "{name}, a program iOS attributes to no service and does not have, used the network just {}",
                if *at >= modified { "after" } else { "before" }
            )
        });
    after_crash.chain(near_unknown).take(5).collect()
}
/// Attachment folders emptied next to a crash of a messages service or the
/// network use of an unknown program, one finding per ten minutes.
fn cleared_messages(
    emptied: &[(i64, &str)],
    crashes: &[(i64, String)],
    unknown: &[(i64, &str)],
    report: &mut Report,
) -> usize {
    let mut cleared: BTreeMap<i64, (i64, Vec<&str>, BTreeSet<String>)> = BTreeMap::new();
    for (modified, path) in emptied {
        let found = causes(*modified, crashes, unknown);
        if found.is_empty() {
            continue;
        }
        let entry = cleared
            .entry(*modified - modified.rem_euclid(600))
            .or_insert((*modified, Vec::new(), BTreeSet::new()));
        entry.0 = entry.0.min(*modified);
        if entry.1.len() < 5 {
            entry.1.push(path);
        }
        entry.2.extend(found);
    }
    let mut signs = 0;
    for (when, paths, found) in cleared.values().take(10) {
        if !room(report) {
            break;
        }
        signs += 1;
        report.findings.push(finding(
            "enigm.heuristic.ios_messages_cleared",
            "ios_messages_cleared",
            "medium",
            "medium",
            &format!(
                "Attachment folders of Messages were emptied on {} ({}): {}",
                rfc3339(*when).unwrap_or_default(),
                paths.join(", "),
                found.iter().cloned().collect::<Vec<_>>().join("; ")
            ),
            rfc3339(*when),
            "Review point: zero-click attacks delete the message that carried them, which empties these folders seconds after the service that read it crashed (NICKNAME) or before their program used the network (Operation Triangulation). Deleting a conversation also empties them.",
            "If you did not delete messages then, keep the phone as it is, preserve the report and ask an expert to review it. Turning on Lockdown Mode blocks most attachments that such attacks use.",
        ));
    }
    signs
}
/// The file in the backup that holds an attachment of Messages.
fn attachment_file(
    backup: &Path,
    files: &BTreeMap<&str, &str>,
    relative: &str,
) -> Option<std::path::PathBuf> {
    let id = files
        .get(relative)
        .filter(|id| id.len() == 40 && id.bytes().all(|c| c.is_ascii_hexdigit()))?;
    Some(backup.join(&id[..2]).join(id))
}
/// Attachments packed the way exploits are.
fn packed_attachments(
    attachments: &[Attachment],
    messages: &[&ManifestEntry],
    backup: &Path,
    report: &mut Report,
) -> usize {
    let files: BTreeMap<&str, &str> = messages
        .iter()
        .filter(|e| e.flags == Some(1))
        .filter_map(|e| Some((e.relative_path.as_deref()?, e.file_id.as_deref()?)))
        .collect();
    let mut signs = 0;
    for attachment in attachments.iter().take(MAX_RECORDS) {
        if !room(report) || signs >= 20 {
            break;
        }
        let Some(relative) = attachment.filename.as_deref().map(|name| {
            name.trim_start_matches("~/")
                .trim_start_matches("/var/mobile/")
                .trim_start_matches("/private/var/mobile/")
        }) else {
            continue;
        };
        let Some(what) =
            attachment_file(backup, &files, relative).and_then(|f| disguise(&f, relative))
        else {
            continue;
        };
        signs += 1;
        let when = attachment
            .isodate
            .as_deref()
            .and_then(seconds)
            .and_then(rfc3339);
        let received = match (attachment.direction.as_deref(), when.as_deref()) {
            (Some("received"), Some(w)) => format!("; received on {w}"),
            (Some("received"), None) => "; received".into(),
            _ => String::new(),
        };
        report.findings.push(finding(
            "enigm.behavior.ios_disguised_attachment",
            "ios_disguised_attachment",
            "high",
            "medium",
            &format!("{}: {what}{received}", relative.rsplit('/').next().unwrap_or(relative)),
            when,
            "Behavioural detection: no published indicator names this file. Messages attachments are never packed this way by Apple's apps; FORCEDENTRY sent PDF files named as GIF images and BLASTPASS sent Wallet passes holding WebP images, so that iOS read them with a vulnerable decoder.",
            "Do not delete the message or reset the phone yet: preserve the report and contact a qualified incident responder or a support organisation for people targeted by surveillance. Turning on Lockdown Mode blocks such attachments.",
        ));
    }
    signs
}

/// Crashes of the messages services in the crash reports, with their time.
fn crash_times(diagnostics: &Path) -> Vec<(i64, String)> {
    walkdir::WalkDir::new(diagnostics.join("crash"))
        .follow_links(false)
        .max_depth(6)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .take(MAX_REPORTS)
        .filter_map(|e| read_bounded(e.path(), 4 * 1024 * 1024))
        .filter_map(|text| parse_crash_report(&text))
        .filter(|c| messages_service(&c.name))
        .filter_map(|c| Some((seconds(c.at.as_deref()?)?, c.name)))
        .collect()
}

/// What packs a file the way exploits are: a document in a file named as a
/// GIF image, as FORCEDENTRY sent them, a Wallet pass holding a WebP image.
/// A document named as another kind of image is most often a file named
/// carelessly, and is left alone.
fn disguise(file: &Path, name: &str) -> Option<&'static str> {
    let extension = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    let meta = std::fs::symlink_metadata(file).ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
        return None;
    }
    if extension == "gif" {
        let mut head = [0u8; 8];
        let mut reader = std::fs::File::open(file).ok()?;
        let read = reader.read(&mut head).ok()?;
        let head = &head[..read];
        if head.starts_with(b"%PDF") {
            return Some("an attachment named as an image is a PDF document, the way FORCEDENTRY reached the image decoder");
        }
        if head.starts_with(b"8BPS") {
            return Some("an attachment named as an image is a Photoshop document, the way FORCEDENTRY reached the image decoder");
        }
        return None;
    }
    if extension == "pkpass"
        && crate::apk::entry_heads(file, 200, 12)
            .iter()
            .any(|(_, head)| {
                head.len() == 12 && head.starts_with(b"RIFF") && &head[8..12] == b"WEBP"
            })
    {
        return Some("a Wallet pass holds a WebP image, the way BLASTPASS was delivered");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finding_in_a_backup_file_names_its_app_and_path() {
        let manifest = vec![ManifestEntry {
            file_id: Some("d739edd2a2a8cecb4d8339bc5026f17b3e038b96".into()),
            domain: Some("AppDomain-com.example.browser".into()),
            relative_path: Some("Library/Caches/sites.json".into()),
            flags: Some(1),
            modified: None,
        }];
        let mut report = Report::new("ios", 1);
        for evidence in [
            "d7/d739edd2a2a8cecb4d8339bc5026f17b3e038b96: tracker.example (subdomain of example)",
            "ios-backup/UDID/d7/d739edd2a2a8cecb4d8339bc5026f17b3e038b96: tracker.example",
            "aa/d739edd2a2a8cecb4d8339bc5026f17b3e038b96: not a backup layout",
        ] {
            report
                .findings
                .push(finding("r", "c", "low", "low", evidence, None, "", ""));
        }
        name_backup_files(&manifest, &mut report);
        assert_eq!(
            report.findings[0].evidence,
            "AppDomain-com.example.browser/Library/Caches/sites.json: tracker.example (subdomain of example)"
        );
        assert!(report.findings[1]
            .evidence
            .starts_with("AppDomain-com.example.browser/"));
        assert!(report.findings[2].evidence.starts_with("aa/"));
    }

    #[test]
    fn windows_paths_name_backup_files_and_mentions_too() {
        let manifest = vec![ManifestEntry {
            file_id: Some("d739edd2a2a8cecb4d8339bc5026f17b3e038b96".into()),
            domain: Some("AppDomain-com.openai.chat".into()),
            relative_path: Some("Library/Application Support/chat.json".into()),
            flags: Some(1),
            modified: None,
        }];
        let place = "backup\\d7\\d739edd2a2a8cecb4d8339bc5026f17b3e038b96";
        let mut report = Report::new("ios", 1);
        let mut named = finding(
            "mvt.x",
            "known_domain_indicator",
            "high",
            "medium",
            &format!("{place}: vendor.example — Vendor (stalkerware)"),
            None,
            "",
            "",
        );
        named.id = "ioc.1".into();
        report.findings.push(named);
        report.places.insert("ioc.1".into(), vec![place.into()]);
        name_backup_files(&manifest, &mut report);
        assert!(report.findings[0]
            .evidence
            .starts_with("AppDomain-com.openai.chat/Library/Application Support/chat.json: "));
        assert_eq!(report.findings[0].category, "mentioned_indicator");
    }

    fn programs() -> Programs {
        Programs::load(None)
    }

    #[test]
    fn names_made_to_look_like_ios_programs_are_recognised() {
        let p = programs();
        // Pegasus's names, from Amnesty International's methodology.
        for (fake, real) in [
            ("launchafd", "launchd"),
            ("nehelprd", "nehelper"),
            ("ckkeyrollfd", "ckkeyrolld"),
            ("PDPDialogs", "PPPDialogs"),
            ("ABSCarryLog", "ASPCarryLog"),
            ("MobileSMSd", "MobileSMS"),
            ("CommsCenterRootHelper", "CommCenterRootHelper"),
            ("com.apple.rapports.events", "com.apple.rapport.events"),
            ("ReminderIntentsUIExtension", "RemindersIntentsUIExtension"),
            (
                "com.apple.Mappit.SnapshotService",
                "com.apple.MapKit.SnapshotService",
            ),
            // Operation Triangulation's: a program iOS no longer has.
            ("BackupAgent", "BackupAgent2"),
        ] {
            assert_eq!(p.imitated(fake), Some(real), "{fake}");
        }
        // iOS's own programs, and names Apple gives to families of them.
        for real in [
            "launchd",
            "IMTransferAgent",
            "BackupAgent2",
            "transparencyd",
            "swtransparencyd",
            "mediaserverd",
        ] {
            assert_eq!(p.imitated(real), None, "{real}");
        }
        assert_eq!(p.imitated("IMTransferAgen"), Some("IMTransferAgent"));
        assert_eq!(p.imitated("bh"), None, "too short to say what it imitates");
        assert_eq!(p.imitated("Diagnostic-2543"), None, "digits alone differ");
        assert_eq!(p.imitated("WhatsApp"), None);
    }

    #[test]
    fn every_built_in_name_is_far_from_the_others() {
        // Were one of them missing on a phone, it would not be taken for an
        // imitation of another.
        let names: Vec<&str> = BUILT_IN.lines().collect();
        let mut close = Vec::new();
        for (i, a) in names.iter().enumerate() {
            let p = Programs {
                names: names
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, n)| n.to_string())
                    .collect(),
            };
            if let Some(b) = p.imitated(a) {
                close.push((*a, b.to_string()));
            }
        }
        // The few legitimate ones (`csfdiagnose` and `lsdiagnose`, `misagent`
        // and `imagent`, `ndoagent` and `neagent`) are all in the list.
        assert!(close.len() <= 4, "{close:?}");
    }

    /// A ZIP archive holding one stored file.
    fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let local = |out: &mut Vec<u8>| {
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);
        };
        local(&mut out);
        let cd = out.len() as u32;
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        let size = out.len() as u32 - cd;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&cd.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn json(dir: &Path, name: &str, value: serde_json::Value) {
        std::fs::write(dir.join(name), serde_json::to_vec(&value).unwrap()).unwrap();
    }

    #[test]
    fn an_ordinary_backup_gives_no_finding() {
        let mvt = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let diagnostics = tempfile::tempdir().unwrap();
        json(
            mvt.path(),
            "datausage.json",
            serde_json::json!([
                {"proc_name": "IMTransferAgent/com.apple.datausage.messages", "bundle_id": "com.apple.datausage.messages", "first_isodate": "2026-11-20 10:00:00.000000", "isodate": "2026-11-20 10:05:00.000000", "wwan_in": 1000.0},
                {"proc_name": "mDNSResponder", "bundle_id": null, "first_isodate": "2026-11-20 10:00:00.000000", "isodate": "2026-11-20 10:05:00.000000", "wifi_in": 10.0},
                {"proc_name": "WhatsApp", "bundle_id": "net.whatsapp.WhatsApp", "first_isodate": "2026-11-20 10:00:00.000000", "isodate": "2026-11-21 10:05:00.000000"},
                {"proc_name": "MANIPULATED [process record deleted]", "bundle_id": null},
            {"proc_name": "1FB47783-A2FE-47D9-B256-DF50EF44BBA4/com.apple.camera", "bundle_id": "com.apple.camera"},
            {"proc_name": "2AC58894-B3EF-48E0-C367-E061F055CCB5", "bundle_id": null, "first_isodate": "2026-11-20 10:01:30.000000", "isodate": "2026-11-20 10:01:40.000000"}
            ]),
        );
        json(
            mvt.path(),
            "manifest.json",
            serde_json::json!([
                {"file_id": "", "domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/ab", "flags": 2, "modified": "2026-11-20 10:01:00.000000"},
                {"file_id": "", "domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/ab/12", "flags": 2, "modified": "2026-11-20 10:01:00.000000"},
                {"file_id": "", "domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/cd/34", "flags": 2, "modified": "2026-11-25 18:00:00.000000"}
            ]),
        );
        let mut report = Report::new("ios", 1);
        analyze(mvt.path(), backup.path(), diagnostics.path(), &mut report);
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert!(report.checks[0]
            .detail
            .starts_with("1 programs that used the network checked"));
        assert!(report.checks[0]
            .detail
            .ends_with("0 sign(s) of how spyware has worked."));
    }

    #[test]
    fn finds_the_traces_spyware_left_in_backups() {
        let mvt = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let diagnostics = tempfile::tempdir().unwrap();
        // Operation Triangulation: an attachment folder emptied, then a
        // program iOS no longer has used the network.
        json(
            mvt.path(),
            "datausage.json",
            serde_json::json!([
                {"proc_name": "IMTransferAgent/com.apple.datausage.messages", "bundle_id": "com.apple.datausage.messages", "first_isodate": "2026-09-13 10:04:11.890351", "isodate": "2026-09-13 10:04:11.890351"},
                {"proc_name": "BackupAgent", "bundle_id": "", "first_isodate": "2026-09-13 10:05:14.744570", "isodate": "2026-09-13 10:05:14.744570", "live_isodate": "2026-09-13 10:05:14.744570", "wwan_in": 734459.0, "wwan_out": 287912.0}
            ]),
        );
        // FORCEDENTRY: a PDF named as a GIF; BLASTPASS: a pass with a WebP.
        let gif = "0123456789abcdef0123456789abcdef01234567";
        let pass = "fedcba9876543210fedcba9876543210fedcba98";
        std::fs::create_dir_all(backup.path().join("01")).unwrap();
        std::fs::create_dir_all(backup.path().join("fe")).unwrap();
        std::fs::write(backup.path().join("01").join(gif), b"%PDF-1.3\n...").unwrap();
        std::fs::write(
            backup.path().join("fe").join(pass),
            stored_zip("background@2x.png", b"RIFF\x10\x00\x00\x00WEBPVP8L"),
        )
        .unwrap();
        json(
            mvt.path(),
            "manifest.json",
            serde_json::json!([
                {"file_id": "", "domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/65", "flags": 2, "modified": "2026-09-13 10:04:54.000000"},
                {"file_id": "", "domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/65/05", "flags": 2, "modified": "2026-09-13 10:04:54.000000"},
                {"file_id": "", "domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/dc/12", "flags": 2, "modified": "2026-11-20 08:00:00.000000"},
                {"file_id": gif, "domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/dc/12/A/image.gif", "flags": 1, "modified": "2026-11-20 08:00:00.000000"},
                {"file_id": pass, "domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/dc/12/B/ticket.pkpass", "flags": 1, "modified": "2026-11-20 08:00:00.000000"}
            ]),
        );
        json(
            mvt.path(),
            "sms_attachments.json",
            serde_json::json!([
                {"filename": "~/Library/SMS/Attachments/dc/12/A/image.gif", "direction": "received", "isodate": "2026-11-20 08:00:00.000000"},
                {"filename": "~/Library/SMS/Attachments/dc/12/B/ticket.pkpass", "direction": "received", "isodate": "2026-11-20 08:00:01.000000"}
            ]),
        );
        let mut report = Report::new("ios", 1);
        analyze(mvt.path(), backup.path(), diagnostics.path(), &mut report);
        let evidence = |rule: &str| {
            report
                .findings
                .iter()
                .filter(|f| f.rule == rule)
                .map(|f| f.evidence.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            evidence("enigm.heuristic.ios_disguised_program"),
            vec!["BackupAgent: a program that used the network on 2026-09-13T10:05:14Z, attributed by iOS to no service, is named like the iOS program BackupAgent2, and no iOS program has its name (1.0 MB)"]
        );
        assert_eq!(
            evidence("enigm.heuristic.ios_messages_cleared"),
            vec!["Attachment folders of Messages were emptied on 2026-09-13T10:04:54Z (Library/SMS/Attachments/65, Library/SMS/Attachments/65/05): BackupAgent, a program iOS attributes to no service and does not have, used the network just after"]
        );
        let packed = evidence("enigm.behavior.ios_disguised_attachment");
        assert_eq!(packed.len(), 2, "{packed:?}");
        assert!(
            packed[0].starts_with("image.gif: an attachment named as an image is a PDF document")
        );
        assert!(packed[1].starts_with("ticket.pkpass: a Wallet pass holds a WebP image"));
        assert!(packed[1].ends_with("; received on 2026-11-20T08:00:01Z"));
    }

    #[test]
    fn a_crash_of_the_messages_service_then_emptied_folders_is_reported() {
        let mvt = tempfile::tempdir().unwrap();
        let diagnostics = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(diagnostics.path().join("crash")).unwrap();
        std::fs::write(
            diagnostics.path().join("crash/imagent-2026-11-20-101010.ips"),
            "{\"bug_type\":\"309\",\"timestamp\":\"2026-11-20 10:10:10.00 +0000\",\"name\":\"imagent\"}\n{\"procName\":\"imagent\",\"procPath\":\"/System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent\"}",
        )
        .unwrap();
        json(
            mvt.path(),
            "manifest.json",
            serde_json::json!([
                {"domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/aa/01", "flags": 2, "modified": "2026-11-20 10:10:30.000000"},
                {"domain": "MediaDomain", "relative_path": "Library/SMS/Attachments/bb/02", "flags": 2, "modified": "2026-11-20 10:30:00.000000"}
            ]),
        );
        let mut report = Report::new("ios", 1);
        analyze(
            mvt.path(),
            Path::new("/nonexistent"),
            diagnostics.path(),
            &mut report,
        );
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert_eq!(
            report.findings[0].evidence,
            "Attachment folders of Messages were emptied on 2026-11-20T10:10:30Z (Library/SMS/Attachments/aa/01): imagent, which reads Messages, crashed just before"
        );
    }

    #[test]
    fn hostile_records_are_skipped() {
        let mvt = tempfile::tempdir().unwrap();
        std::fs::write(mvt.path().join("datausage.json"), b"{not json").unwrap();
        json(
            mvt.path(),
            "manifest.json",
            serde_json::json!([{"flags": "x"}, 7, null, {"relative_path": "Library/SMS/Attachments/../..", "domain": "MediaDomain", "flags": 2, "modified": "yesterday"}]),
        );
        json(
            mvt.path(),
            "sms_attachments.json",
            serde_json::json!([{"filename": "~/Library/SMS/Attachments/x/../../../../etc/passwd.gif"}]),
        );
        let mut report = Report::new("ios", 1);
        analyze(
            mvt.path(),
            Path::new("/nonexistent"),
            mvt.path(),
            &mut report,
        );
        assert!(report.findings.is_empty());
        assert_eq!(seconds("2026-11-20 10:10:30.000000"), Some(1795169430));
        assert_eq!(seconds("2026-11-20T10:10:30+01:00"), Some(1795165830));
        assert_eq!(seconds("2026-13-40 99:00:00"), None);
    }
}
