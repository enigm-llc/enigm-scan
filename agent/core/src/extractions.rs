//! Enigm's own analysis of the records MVT extracts, beyond indicator
//! matching: links received in messages and visited in browsers that
//! impersonate a brand (see `links.rs`), and iPhone configuration profiles
//! that can intercept traffic or manage the phone.
//!
//! MVT writes `urls.json` (links in SMS, iMessage and WhatsApp messages),
//! per-browser history files and `configuration_profiles.json` into its
//! output directory. Files are read with size bounds and treated as
//! untrusted; a missing file means the artifact was not available.
use crate::{
    links::{self, Context},
    model::{bounded, Finding, Report},
};
use serde::{
    de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, path::Path};

// The backup's file list of a full 2 TB iPhone is among these files.
const MAX_FILE: u64 = 4 * 1024 * 1024 * 1024;
const MAX_RECORDS: usize = 10_000_000;
/// Values kept across all records: room for every record at its usual size,
/// so the budget grows with the record limit.
const MAX_RETAINED_NODES: usize = MAX_RECORDS * 32;
/// One record may be large and ordinary: a content filter's profile lists
/// thousands of sites, a visited `data:` address holds a whole page.
const MAX_RECORD_NODES: usize = 1_000_000;
const MAX_RECORD_STRING_BYTES: usize = 64 * 1024 * 1024;
const MAX_LINK_FINDINGS: usize = 30;
const MAX_PROFILE_PAYLOADS: usize = 100;

#[derive(Deserialize)]
struct UrlRecord {
    url: Option<String>,
    #[serde(default)]
    expanded_url: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    source: Option<String>,
}
#[derive(Deserialize)]
struct VisitRecord {
    url: Option<String>,
    #[serde(default)]
    isodate: Option<String>,
}
#[derive(Deserialize)]
struct ManifestRecord {
    #[serde(default)]
    relative_path: Option<String>,
    #[serde(default)]
    domain: Option<String>,
}
#[derive(Deserialize)]
struct ProfileRecord {
    #[serde(default)]
    plist: Option<ProfilePlist>,
    #[serde(default)]
    install_date: Option<String>,
}
#[derive(Deserialize)]
struct ProfilePlist {
    #[serde(
        default,
        rename = "PayloadDisplayName",
        deserialize_with = "optional_string"
    )]
    display_name: Option<String>,
    #[serde(
        default,
        rename = "PayloadIdentifier",
        deserialize_with = "optional_string"
    )]
    identifier: Option<String>,
    #[serde(
        default,
        rename = "PayloadOrganization",
        deserialize_with = "optional_string"
    )]
    organisation: Option<String>,
    #[serde(
        default,
        rename = "PayloadContent",
        deserialize_with = "profile_payloads"
    )]
    contents: Vec<ProfilePayload>,
}
#[derive(Default)]
struct ProfilePayload {
    kind: Option<String>,
    /// Whether iOS recorded the certificate as a root (`IsRoot`): only a
    /// root can be turned on in Certificate Trust Settings.
    root: Option<bool>,
}

fn optional_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    OptionalStringSeed.deserialize(deserializer)
}

struct OptionalStringSeed;
impl<'de> DeserializeSeed<'de> for OptionalStringSeed {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(OptionalStringVisitor)
    }
}

struct OptionalStringVisitor;
impl<'de> Visitor<'de> for OptionalStringVisitor {
    type Value = Option<String>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string or an ignored value")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Some(value.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(Some(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        while sequence.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
}

struct ProfilePayloadSeed;
impl<'de> DeserializeSeed<'de> for ProfilePayloadSeed {
    type Value = ProfilePayload;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(ProfilePayloadVisitor)
    }
}

struct ProfilePayloadVisitor;
impl<'de> Visitor<'de> for ProfilePayloadVisitor {
    type Value = ProfilePayload;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a configuration profile payload")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut payload = ProfilePayload::default();
        while let Some(key) = map.next_key::<String>()? {
            if key == "PayloadType" {
                payload.kind = map.next_value_seed(OptionalStringSeed)?;
            } else if key == "IsRoot" {
                payload.root = map.next_value::<serde_json::Value>()?.as_bool();
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(payload)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        while sequence.next_element::<IgnoredAny>()?.is_some() {}
        Ok(ProfilePayload::default())
    }

    fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(ProfilePayload::default())
    }

    fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(ProfilePayload::default())
    }

    fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(ProfilePayload::default())
    }

    fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(ProfilePayload::default())
    }

    fn visit_str<E: serde::de::Error>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(ProfilePayload::default())
    }

    fn visit_string<E: serde::de::Error>(self, _value: String) -> Result<Self::Value, E> {
        Ok(ProfilePayload::default())
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(ProfilePayload::default())
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(ProfilePayload::default())
    }
}

fn profile_payloads<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<ProfilePayload>, D::Error> {
    struct PayloadVisitor;
    impl<'de> Visitor<'de> for PayloadVisitor {
        type Value = Vec<ProfilePayload>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an array of configuration profile payloads")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
            let mut payloads = Vec::new();
            // Only what lets a profile intercept or manage is kept: harmless
            // payloads in front of it, however many, do not hide it.
            while let Some(payload) = sequence.next_element_seed(ProfilePayloadSeed)? {
                let risky = payload
                    .kind
                    .as_deref()
                    .is_some_and(|kind| RISKY_PAYLOADS.iter().any(|(t, _, _)| *t == kind));
                if risky && payloads.len() < MAX_PROFILE_PAYLOADS {
                    payloads.push(payload);
                }
            }
            Ok(payloads)
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(Vec::new())
        }

        fn visit_bool<E: serde::de::Error>(self, _value: bool) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_i64<E: serde::de::Error>(self, _value: i64) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_u64<E: serde::de::Error>(self, _value: u64) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_f64<E: serde::de::Error>(self, _value: f64) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_str<E: serde::de::Error>(self, _value: &str) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_string<E: serde::de::Error>(self, _value: String) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
    }
    deserializer.deserialize_any(PayloadVisitor)
}

fn read<T: for<'de> Deserialize<'de>>(dir: &Path, name: &str) -> Option<Vec<T>> {
    let path = dir.join(name);
    crate::bounded_json::read_array(
        &path,
        crate::bounded_json::Limits {
            max_file_bytes: MAX_FILE,
            max_records: MAX_RECORDS,
            max_retained_nodes: MAX_RETAINED_NODES,
            max_retained_string_bytes: MAX_FILE as usize,
            max_record_nodes: MAX_RECORD_NODES,
            max_record_string_bytes: MAX_RECORD_STRING_BYTES,
        },
        crate::bounded_json::InvalidRecord::Reject,
    )
}
/// Names of the files in the iPhone backup (MVT's `manifest.json`) compared
/// with the file names published for spyware. Paths are matched by MVT; a
/// published name may sit in any folder.
pub fn file_names(dir: &Path, rules: &crate::rules::VerifiedRules, report: &mut Report) {
    let Some(records) = read::<ManifestRecord>(dir, "manifest.json") else {
        return;
    };
    let mut matches = crate::scan::Matches::new(rules);
    for record in &records {
        let Some(path) = record.relative_path.as_deref() else {
            continue;
        };
        let Some(name) = path.rsplit('/').next().filter(|n| !n.is_empty()) else {
            continue;
        };
        let artifact = bounded(
            &format!(
                "file in the iPhone backup: {}{}",
                record
                    .domain
                    .as_deref()
                    .map(|d| format!("{d} "))
                    .unwrap_or_default(),
                path
            ),
            500,
        );
        matches.inspect(report, crate::rules::Kind::FileName, name, &artifact, None);
    }
}
/// A date of MVT's iPhone modules (`2026-04-15 06:20:02.000000`, always UTC)
/// as `2026-04-15T06:20:02Z`, or an RFC 3339 date as it is. Any other text,
/// such as a date without a time, is no date.
pub fn utc_date(value: &str) -> Option<String> {
    let date = mvt_date(value);
    time::OffsetDateTime::parse(&date, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|_| date)
}
/// MVT's `2026-04-15 06:20:02.000000` (UTC) as `2026-04-15T06:20:02Z`;
/// anything else as it is, bounded.
fn mvt_date(value: &str) -> String {
    let b = value.as_bytes();
    let shaped = value.len() >= 19
        && value.is_char_boundary(19)
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':';
    if shaped {
        format!("{}T{}Z", &value[..10], &value[11..19])
    } else {
        bounded(value, 40)
    }
}
#[derive(Default)]
struct Sighting {
    severity: &'static str,
    reason: String,
    sources: Vec<String>,
    count: usize,
    example: String,
    first: Option<String>,
    last: Option<String>,
}
/// A link reduced to scheme, host and a short path, without query strings
/// that may carry personal tokens.
fn shorten(url: &str) -> String {
    let base = url.split(['?', '#']).next().unwrap_or(url);
    bounded(base, 160)
}
fn rank(severity: &str) -> u8 {
    match severity {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    }
}

pub fn analyze(dir: &Path, report: &mut Report) {
    let mut hosts: BTreeMap<String, Sighting> = BTreeMap::new();
    // Messages first: a browser visit to a domain already suspicious from a
    // message shows that the link was opened, whatever the browsing rules say.
    let mut observe = |link: &str, context: Context, source: &str, when: Option<&str>| {
        let found = links::assess_in(link, context).or_else(|| {
            let host = links::host_of(link)?;
            hosts
                .contains_key(&host)
                .then(|| links::assess_in(link, Context::Message))?
        });
        let Some(found) = found else {
            return;
        };
        let entry = hosts.entry(found.host.clone()).or_default();
        if rank(found.severity) > rank(entry.severity) || entry.reason.is_empty() {
            entry.severity = found.severity;
            entry.reason = found.reason;
        }
        entry.count += 1;
        if !entry.sources.iter().any(|s| s == source) {
            entry.sources.push(source.to_string());
        }
        if entry.example.is_empty() {
            entry.example = shorten(link);
        }
        if let Some(when) = when.and_then(utc_date) {
            if entry.first.as_ref().is_none_or(|f| when < *f) {
                entry.first = Some(when.clone());
            }
            if entry.last.as_ref().is_none_or(|l| when > *l) {
                entry.last = Some(when);
            }
        }
    };
    let mut message_links = None;
    if let Some(records) = read::<UrlRecord>(dir, "urls.json") {
        message_links = Some(records.len());
        for r in &records {
            let source = match r.source.as_deref() {
                Some("sms") => "SMS or iMessage",
                Some("whatsapp") => "WhatsApp",
                _ => "message",
            };
            for link in [r.url.as_deref(), r.expanded_url.as_deref()]
                .into_iter()
                .flatten()
            {
                observe(link, Context::Message, source, r.timestamp.as_deref());
            }
        }
    }
    let mut visits = None;
    let mut read_browsers = Vec::new();
    for (file, browser) in [
        ("safari_history.json", "Safari history"),
        ("chrome_history.json", "Chrome history"),
        ("firefox_history.json", "Firefox history"),
    ] {
        if let Some(records) = read::<VisitRecord>(dir, file) {
            read_browsers.push(file);
            *visits.get_or_insert(0) += records.len();
            for r in &records {
                if let Some(url) = r.url.as_deref() {
                    observe(url, Context::Browsing, browser, r.isodate.as_deref());
                }
            }
        }
    }
    let mut ordered: Vec<(String, Sighting)> = hosts.into_iter().collect();
    ordered.sort_by(|a, b| {
        rank(b.1.severity)
            .cmp(&rank(a.1.severity))
            .then(a.0.cmp(&b.0))
    });
    let suspicious = ordered.len();
    for (host, s) in ordered.into_iter().take(MAX_LINK_FINDINGS) {
        if report.findings.len() >= 500 {
            break;
        }
        let seen = match (&s.first, &s.last) {
            (Some(f), Some(l)) if f != l => format!(" between {f} and {l}"),
            (Some(f), _) => format!(" on {f}"),
            _ => String::new(),
        };
        let evidence = format!(
            "{host}: {}. Seen {} time(s) in {}{seen}, e.g. {}",
            s.reason,
            s.count,
            s.sources.join(", "),
            s.example
        );
        report.findings.push(finding(
            "enigm.heuristic.suspicious_link",
            "suspicious_link",
            s.severity,
            &evidence,
            s.last.clone(),
            "Review point: the domain imitates a trusted brand, is a bare address or is on a free service that hides who runs it. Spyware and phishing are often delivered this way, but this alone does not show that the link was opened or that anything was installed.",
            "Do not open the link. If you opened it, note when, keep the phone as it is and ask an expert to review the device; the date helps them look for traces.",
        ));
    }
    let profiles = read::<ProfileRecord>(dir, "configuration_profiles.json");
    let profile_count = profiles.as_ref().map(Vec::len);
    let mut risky_profiles = 0;
    for p in profiles.unwrap_or_default().iter().take(200) {
        if let Some((evidence, severity)) = profile(p) {
            risky_profiles += 1;
            if report.findings.len() < 500 {
                report.findings.push(finding(
                    "enigm.heuristic.ios_configuration_profile",
                    "ios_configuration_profile",
                    severity,
                    &evidence,
                    p.install_date.as_deref().and_then(utc_date),
                    "Review point: schools, employers and some VPN or filtering apps install such profiles on purpose. Stalkerware and targeted attacks also use them to read traffic or control the phone.",
                    "If you do not recognise this profile, remove it in Settings > General > VPN & Device Management and ask an expert to review the phone.",
                ));
            }
        }
    }
    // A file that is there and could not be read is a gap, not an absence.
    let unread: Vec<&str> = [
        ("urls.json", "links in messages"),
        ("safari_history.json", "Safari history"),
        ("chrome_history.json", "Chrome history"),
        ("firefox_history.json", "Firefox history"),
        ("configuration_profiles.json", "configuration profiles"),
    ]
    .into_iter()
    .filter(|(file, _)| dir.join(file).exists())
    .filter(|(file, _)| match *file {
        "urls.json" => message_links.is_none(),
        "configuration_profiles.json" => profile_count.is_none(),
        _ => !read_browsers.contains(file),
    })
    .map(|(_, what)| what)
    .collect();
    if message_links.is_none() && visits.is_none() && profile_count.is_none() && unread.is_empty() {
        return;
    }
    let gap = if unread.is_empty() {
        String::new()
    } else {
        format!(" Could not be read: {}.", unread.join(", "))
    };
    let part = |n: Option<usize>, what: &str| match n {
        Some(n) => format!("{n} {what}"),
        None => format!("no {what} available"),
    };
    report.check(
        "enigm_link_and_profile_analysis",
        if unread.is_empty() {
            "completed"
        } else {
            "failed"
        },
        &format!(
            "{}, {} and {} were checked for domains impersonating trusted brands, look-alike letters, bare IP links, links to dynamic DNS names or tunnels, and profiles able to intercept traffic or manage the phone. {suspicious} suspicious domain(s){}; {risky_profiles} profile(s) for review. A link that looks legitimate can still be malicious.{gap}",
            part(message_links, "links in messages"),
            part(visits, "browser visits"),
            part(profile_count, "configuration profiles"),
            if suspicious > MAX_LINK_FINDINGS { format!(" (first {MAX_LINK_FINDINGS} listed)") } else { String::new() },
        ),
    );
}

/// Payload types that let a profile read or redirect traffic, or control
/// the phone, with what they allow.
const RISKY_PAYLOADS: &[(&str, &str, bool)] = &[
    (
        "com.apple.security.root",
        "installs a certificate authority, which can decrypt secure connections once it is turned on in Certificate Trust Settings",
        true,
    ),
    (
        "com.apple.security.pem",
        "installs a certificate, which can decrypt secure connections only if it is a certificate authority turned on in Certificate Trust Settings",
        true,
    ),
    (
        "com.apple.security.pkcs1",
        "installs a certificate, which can decrypt secure connections only if it is a certificate authority turned on in Certificate Trust Settings",
        true,
    ),
    (
        "com.apple.mdm",
        "enrols the iPhone in remote device management",
        false,
    ),
    (
        "com.apple.vpn.managed",
        "routes traffic through a VPN",
        false,
    ),
    (
        "com.apple.vpn.managed.applayer",
        "routes app traffic through a VPN",
        false,
    ),
    (
        "com.apple.proxy.http.global",
        "sends all web traffic through a proxy",
        false,
    ),
    (
        "com.apple.dnsSettings.managed",
        "sets the DNS servers that resolve every address",
        false,
    ),
    (
        "com.apple.dnsProxy.managed",
        "sends DNS lookups through an app",
        false,
    ),
    (
        "com.apple.webcontent-filter",
        "inspects web traffic with a content filter",
        false,
    ),
];
fn profile(record: &ProfileRecord) -> Option<(String, &'static str)> {
    let plist = record.plist.as_ref()?;
    let text = |value: Option<&str>| value.map(|s| bounded(s, 120)).filter(|s| !s.is_empty());
    let mut powers: Vec<&str> = Vec::new();
    let mut certificate = false;
    let mut interception = false;
    for payload in &plist.contents {
        let Some(kind) = payload.kind.as_deref() else {
            continue;
        };
        // A certificate iOS recorded as not a root (a person's own
        // certificate, an intermediate authority) cannot be trusted for
        // secure connections; one recorded as a root can.
        let kind = match (kind, payload.root) {
            ("com.apple.security.pem" | "com.apple.security.pkcs1", Some(false)) => continue,
            ("com.apple.security.pem" | "com.apple.security.pkcs1", Some(true)) => {
                "com.apple.security.root"
            }
            _ => kind,
        };
        if let Some((_, power, is_cert)) = RISKY_PAYLOADS.iter().find(|(t, _, _)| *t == kind) {
            if !powers.contains(power) {
                powers.push(power);
            }
            certificate |= *is_cert;
            interception |= kind.contains("vpn") || kind.contains("proxy") || kind.contains("dns");
        }
    }
    if powers.is_empty() {
        return None;
    }
    let name = text(plist.display_name.as_deref()).unwrap_or_else(|| "unnamed profile".into());
    let identifier = text(plist.identifier.as_deref()).unwrap_or_default();
    let organisation = text(plist.organisation.as_deref())
        .map(|o| format!(" from {o}"))
        .unwrap_or_default();
    let installed = record
        .install_date
        .as_deref()
        .map(|d| format!(", installed {}", mvt_date(d)))
        .unwrap_or_default();
    let severity = if certificate && interception {
        "high"
    } else {
        "medium"
    };
    Some((
        format!(
            "Configuration profile \"{name}\"{organisation} ({identifier}){installed}: {}",
            powers.join("; ")
        ),
        severity,
    ))
}
pub(crate) fn finding(
    rule: &str,
    category: &str,
    severity: &str,
    evidence: &str,
    timestamp: Option<String>,
    limitation: &str,
    recommendation: &str,
) -> Finding {
    let digest = Sha256::digest(format!("{rule}\0{evidence}").as_bytes());
    Finding {
        id: format!("enigm.{}", crate::hex(&digest))[..46].into(),
        category: category.into(),
        source: "https://github.com/enigm-llc/enigm-scan".into(),
        evidence: bounded(evidence, 1800),
        severity: severity.into(),
        confidence: "low".into(),
        timestamp,
        rule: rule.into(),
        rule_version: "1".into(),
        subject: None,
        techniques: Vec::new(),
        limitations: vec![limitation.into()],
        recommendation: recommendation.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn write(dir: &Path, name: &str, value: serde_json::Value) {
        std::fs::write(dir.join(name), serde_json::to_vec(&value).unwrap()).unwrap();
    }
    #[test]
    fn a_management_profile_is_not_hidden_by_what_surrounds_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut payloads =
            vec![serde_json::json!({"PayloadType": "com.apple.webClip.managed"}); 150];
        payloads.push(serde_json::json!({"PayloadType": "com.apple.mdm"}));
        let sites: Vec<String> = (0..30_000).map(|i| format!("site{i}.example")).collect();
        let profiles = serde_json::json!([
            {"plist": {"PayloadDisplayName": "Filter", "PayloadContent": [
                {"PayloadType": "com.example.sites", "Sites": sites}]}},
            {"plist": {"PayloadDisplayName": "Clips", "PayloadContent": payloads}},
        ]);
        let file = dir.path().join("configuration_profiles.json");
        std::fs::write(&file, profiles.to_string()).unwrap();
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), &mut report);
        assert_eq!(report.findings.len(), 1);
        assert!(report.findings[0].evidence.contains("device management"));
        assert_eq!(report.checks[0].status, "completed");
        // Damaged: said, not taken for a phone without profiles.
        std::fs::write(&file, &profiles.to_string()[..5000]).unwrap();
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), &mut report);
        assert_eq!(report.checks[0].status, "failed");
        assert!(report.checks[0]
            .detail
            .ends_with("Could not be read: configuration profiles."));
    }
    #[test]
    fn flags_impersonating_links_once_per_domain_with_dates_and_sources() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "urls.json",
            serde_json::json!([
                {"url": "https://apple-id-verify.com/a?token=secret", "expanded_url": null, "timestamp": "2026-11-01 10:00:00.000000", "source": "sms"},
                {"url": "https://apple-id-verify.com/b", "expanded_url": null, "timestamp": "2026-11-03 10:00:00.000000", "source": "whatsapp"},
                {"url": "https://www.apple.com/iphone", "timestamp": "2026-11-02T10:00:00+00:00", "source": "sms"},
                {"url": "https://bit.ly/x", "expanded_url": "https://xn--pple-43d.com/login", "timestamp": null, "source": "sms"}
            ]),
        );
        write(
            dir.path(),
            "safari_history.json",
            serde_json::json!([
                {"url": "https://google-analytics.com/collect", "isodate": "2026-11-02 10:00:00.000000"},
                {"url": "https://apple-id-verify.com/a", "isodate": "2026-11-01 10:05:00.000000"},
                {"url": "https://elpais.com"}
            ]),
        );
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), &mut report);
        assert_eq!(report.findings.len(), 2);
        let homograph = &report.findings[0];
        assert_eq!(homograph.severity, "high");
        assert!(homograph.evidence.starts_with("xn--pple-43d.com"));
        let lure = &report.findings[1];
        assert!(lure.evidence.contains("Seen 3 time(s) in SMS or iMessage, WhatsApp, Safari history between 2026-11-01T10:00:00Z and 2026-11-03T10:00:00Z"), "{}", lure.evidence);
        assert!(!lure.evidence.contains("secret"));
        assert_eq!(lure.timestamp.as_deref(), Some("2026-11-03T10:00:00Z"));
        assert!(report
            .findings
            .iter()
            .all(|f| f.rule.starts_with("enigm.heuristic.") && f.confidence == "low"));
        let check = &report.checks[0];
        assert!(check.detail.starts_with(
            "4 links in messages, 3 browser visits and no configuration profiles available"
        ));
    }
    #[test]
    fn mvt_dates_read_as_utc_times() {
        assert_eq!(
            mvt_date("2026-04-15 06:20:02.000000"),
            "2026-04-15T06:20:02Z"
        );
        assert_eq!(mvt_date("2026-04-15 06:20:02"), "2026-04-15T06:20:02Z");
        assert_eq!(mvt_date("yesterday"), "yesterday");
        assert_eq!(mvt_date("2026-04-15 06:20:0é"), "2026-04-15 06:20:0é");
    }

    #[test]
    fn profiles_that_intercept_traffic_or_manage_the_phone_are_review_points() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "configuration_profiles.json",
            serde_json::json!([
                {"plist": {"PayloadDisplayName": "Security Update", "PayloadIdentifier": "com.example.update", "PayloadContent": [
                    {"PayloadType": "com.apple.security.root"}, {"PayloadType": "com.apple.proxy.http.global"}]}, "install_date": "2026-11-20T08:00:00Z"},
                {"plist": {"PayloadDisplayName": "School", "PayloadOrganization": "Example School", "PayloadIdentifier": "edu.example.mdm", "PayloadContent": [{"PayloadType": "com.apple.mdm"}]}},
                {"plist": {"PayloadDisplayName": "Wi-Fi", "PayloadContent": [{"PayloadType": "com.apple.wifi.managed"}]}}
            ]),
        );
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), &mut report);
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.findings[0].severity, "high");
        assert!(
            report.findings[0]
                .evidence
                .contains("certificate authority")
                && report.findings[0].evidence.contains("proxy")
        );
        assert_eq!(
            report.findings[0].timestamp.as_deref(),
            Some("2026-11-20T08:00:00Z")
        );
        assert_eq!(report.findings[1].severity, "medium");
        assert!(report.findings[1].evidence.contains("from Example School"));
    }
    #[test]
    fn only_a_root_certificate_can_read_secure_connections() {
        let dir = tempfile::tempdir().unwrap();
        // A person's own certificate with its issuer's intermediate
        // authority, as a national identity certificate installs, and a
        // root installed the same way.
        write(
            dir.path(),
            "configuration_profiles.json",
            serde_json::json!([
                {"plist": {"PayloadDisplayName": "Personal certificate", "PayloadIdentifier": "localhost.1", "PayloadContent": [
                    {"PayloadType": "com.apple.security.pkcs12", "IsIdentity": true, "IsRoot": false},
                    {"PayloadType": "com.apple.security.pkcs1", "IsRoot": false}]}},
                {"plist": {"PayloadDisplayName": "Office", "PayloadIdentifier": "localhost.2", "PayloadContent": [
                    {"PayloadType": "com.apple.security.pem", "IsRoot": true}]}},
                {"plist": {"PayloadDisplayName": "Unknown", "PayloadIdentifier": "localhost.3", "PayloadContent": [
                    {"PayloadType": "com.apple.security.pkcs1", "IsRoot": "yes"}]}}
            ]),
        );
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), &mut report);
        let evidence: Vec<&str> = report
            .findings
            .iter()
            .map(|f| f.evidence.as_str())
            .collect();
        assert_eq!(evidence.len(), 2, "{evidence:?}");
        assert!(
            evidence[0].contains("\"Office\"")
                && evidence[0].contains("installs a certificate authority")
        );
        // Without a readable root flag, the certificate stays a review point.
        assert!(
            evidence[1].contains("\"Unknown\"")
                && evidence[1].contains("only if it is a certificate authority")
        );
    }
    #[test]
    fn missing_files_add_nothing_and_hostile_ones_are_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let mut report = Report::new("ios", 1);
        analyze(dir.path(), &mut report);
        assert!(report.findings.is_empty() && report.checks.is_empty());
        std::fs::write(dir.path().join("urls.json"), b"{not json").unwrap();
        write(
            dir.path(),
            "safari_history.json",
            serde_json::json!({"url": "x"}),
        );
        analyze(dir.path(), &mut report);
        assert!(report.findings.is_empty());
        assert_eq!(report.checks[0].status, "failed");
        assert!(report.checks[0]
            .detail
            .ends_with("Could not be read: links in messages, Safari history."));
    }
}
