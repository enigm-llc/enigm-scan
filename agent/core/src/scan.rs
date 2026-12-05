use crate::{
    model::{bounded, Finding, Report},
    rules::{Kind, Rule, VerifiedRules},
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
const TEXT_LIMIT: usize = 2 * 1024 * 1024;
const ENTRY_LIMIT: usize = 1_000_000;
const DURATION_LIMIT: Duration = Duration::from_secs(3600);
/// Different known addresses in one file from which it is taken as a list
/// of them (a block list) rather than traces of their use.
const LIST_HITS: usize = 10;
pub struct Matches<'a> {
    pub rules: &'a VerifiedRules,
    seen: HashSet<String>,
    /// The finding already made for an indicator and value, its evidence and
    /// how many more places held the same value: one finding, not one per file.
    groups: std::collections::HashMap<String, (String, String, usize)>,
    pub truncated: bool,
}
impl<'a> Matches<'a> {
    pub fn new(rules: &'a VerifiedRules) -> Self {
        Self {
            rules,
            seen: HashSet::new(),
            groups: std::collections::HashMap::new(),
            truncated: false,
        }
    }
    /// Adds a further place to the finding already made for `group`; false
    /// when there is none (or it is no longer in the report).
    fn regroup(&mut self, report: &mut Report, group: &str) -> bool {
        let Some((id, evidence, more)) = self.groups.get_mut(group) else {
            return false;
        };
        let Some(finding) = report.findings.iter_mut().find(|f| &f.id == id) else {
            return false;
        };
        *more += 1;
        finding.evidence = bounded(&format!("{evidence}; seen {more} more time(s)"), 1800);
        true
    }
    pub fn add(
        &mut self,
        report: &mut Report,
        rule: &Rule,
        artifact: &str,
        value: &str,
        timestamp: Option<String>,
    ) {
        self.add_via(report, rule, artifact, value, timestamp, None)
    }
    /// `parent` is the published domain when `value` is one of its subdomains.
    pub fn add_via(
        &mut self,
        report: &mut Report,
        rule: &Rule,
        artifact: &str,
        value: &str,
        timestamp: Option<String>,
        parent: Option<&str>,
    ) {
        let key = format!("{}\0{}\0{}", rule.id, artifact, value);
        if !self.seen.insert(key.clone()) {
            return;
        }
        let group = format!("{}\0{}", rule.id, value);
        if self.regroup(report, &group) {
            if let Some((id, _, _)) = self.groups.get(&group) {
                let places = report.places.entry(id.clone()).or_default();
                if places.len() < 200 {
                    places.push(bounded(artifact, 500));
                }
            }
            return;
        }
        if report.findings.len() >= 500 {
            self.truncated = true;
            return;
        }
        let digest = Sha256::digest(key.as_bytes());
        let id = format!("ioc.{}", crate::hex(&digest));
        let monitoring = rule.watchware();
        // Some sources give no publication date (the compiler records
        // "date unavailable"): said in words, never shown as a date.
        let published = match rule.published.strip_prefix("date unavailable, ") {
            Some(family) => format!(
                "Published indicator of {family}, without a publication date from its source"
            ),
            None if rule.published == "date unavailable" => {
                "Published indicator, without a publication date from its source".to_string()
            }
            None => format!("Published indicator: {}", rule.published),
        };
        let mut limitations = vec![if monitoring {
            format!("{published}. Monitoring apps (watchware) such as parental-control or location-sharing apps are often installed knowingly; they are also used to follow people without their consent.")
        } else {
            format!("{published}. Historical infrastructure may have changed ownership. A match alone does not prove infection.")
        }];
        let confidence = rule.confidence(self.rules.issued_at());
        if confidence == "low" && matches!(rule.kind, Kind::Domain | Kind::Ip) {
            if let Some(published) = rule.published_at() {
                let years = (self.rules.issued_at() - published).max(0) / (365 * 86400);
                limitations.push(format!("Published {years} years ago: the domain or address may belong to someone else today. A match in old messages or history still points to that time."));
            }
        }
        let mut evidence = match parent {
            Some(parent) => {
                limitations.push(format!("Matched as a subdomain of the published domain {parent}, which its registrant controls."));
                format!("{}: {} (subdomain of {})", artifact, value, parent)
            }
            None => format!("{}: {}", artifact, value),
        };
        if let Some(family) = rule.family() {
            evidence.push_str(&format!(" — {family}"));
        }
        let evidence_class = rule.evidence(self.rules.issued_at());
        let (category, severity, recommendation) = if monitoring {
            ("known_monitoring_app".to_string(), "low", "If you did not install this app or agree to be monitored, someone may be following your location or messages: seek help from a support organisation before removing it.")
        } else if evidence_class == crate::rules::Evidence::Historical {
            // Old infrastructure: shown as a point to review with its date.
            (format!("historical_{:?}_indicator", rule.kind).to_lowercase(), "low", "Check when this was seen. If it is recent and you do not recognise it, have the phone reviewed by an expert; an old visit to an address that has since changed hands is not a sign of infection.")
        } else {
            (format!("known_{:?}_indicator", rule.kind).to_lowercase(), evidence_class.severity(), "Preserve the report and consult a qualified incident responder before modifying the device.")
        };
        let evidence = bounded(&evidence, 1800);
        self.groups.insert(group, (id.clone(), evidence.clone(), 0));
        report
            .places
            .insert(id.clone(), vec![bounded(artifact, 500)]);
        report.findings.push(Finding {
            id,
            category,
            source: rule.source.clone(),
            evidence,
            severity: severity.into(),
            confidence: confidence.into(),
            timestamp,
            rule: rule.id.clone(),
            rule_version: self.rules.version().to_string(),
            subject: None,
            limitations,
            recommendation: recommendation.into(),
        });
    }
    pub fn inspect(
        &mut self,
        report: &mut Report,
        kind: Kind,
        value: &str,
        artifact: &str,
        at: Option<String>,
    ) {
        if kind == Kind::Domain {
            // The most specific publication only: an indicator for this very
            // host wins over one for a parent domain, and a closer parent over
            // a farther one, so one host never shows up as several findings.
            let found = self.rules.domain_matches(value);
            let closest = found
                .iter()
                .map(|(_, parent)| parent.as_ref().map_or(usize::MAX, String::len))
                .max();
            for (rule, parent) in found {
                if Some(parent.as_ref().map_or(usize::MAX, String::len)) == closest {
                    self.add_via(report, rule, artifact, value, at.clone(), parent.as_deref());
                }
            }
            return;
        }
        for rule in self.rules.matches(kind, value) {
            self.add(report, rule, artifact, value, at.clone());
        }
    }
    pub fn text(&mut self, report: &mut Report, text: &str, artifact: &str) {
        for (kind, value) in text_candidates(self.rules, text) {
            self.inspect(report, kind, &value, artifact, None);
        }
    }
}
/// Host (exact or subdomain of a published domain, at label boundaries) and
/// IP matches in text, never substring matches; no DNS is
/// resolved. Only tokens that can be a domain or an IP (containing `.` or `:`)
/// are normalized, which keeps large text artifacts cheap to scan.
fn text_candidates(rules: &VerifiedRules, text: &str) -> Vec<(Kind, String)> {
    let mut hits = Vec::new();
    for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || ".:-_/%?=&".contains(c))) {
        if token.len() > 2048 || token.len() < 4 || !token.contains(['.', ':']) {
            continue;
        }
        let host;
        let value = if token.starts_with("https://") || token.starts_with("http://") {
            match url::Url::parse(token)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
            {
                Some(h) => {
                    host = h;
                    host.as_str()
                }
                None => continue,
            }
        } else {
            token
        };
        if !rules.domain_matches(value).is_empty() {
            hits.push((Kind::Domain, value.to_string()));
        }
        if !rules.matches(Kind::Ip, value).is_empty() {
            hits.push((Kind::Ip, value.to_string()));
        }
    }
    hits
}
/// What one worker learned from one file: its hash and matching tokens.
struct FileResult {
    artifact: String,
    hash: String,
    bytes: u64,
    hits: Vec<(Kind, String)>,
}
fn examine(
    dir: &cap_std::fs::Dir,
    relative: &Path,
    rules: &VerifiedRules,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Option<FileResult> {
    let mut file = dir.open(relative).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let mut bytes = Vec::with_capacity(metadata.len().min(TEXT_LIMIT as u64) as usize);
    let mut hash = Sha256::new();
    let mut file_bytes = 0u64;
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        if cancel.load(Ordering::Relaxed) || Instant::now() > deadline {
            return None;
        }
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                hash.update(&buffer[..n]);
                file_bytes += n as u64;
                let remaining = TEXT_LIMIT.saturating_sub(bytes.len());
                bytes.extend_from_slice(&buffer[..n.min(remaining)]);
            }
            Err(_) => return None,
        }
    }
    // Only UTF-8 text is tokenized; binary artifacts need format-specific adapters.
    let hits = if file_bytes <= TEXT_LIMIT as u64 {
        std::str::from_utf8(&bytes)
            .map(|text| text_candidates(rules, text))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Some(FileResult {
        artifact: bounded(&relative.to_string_lossy(), 500),
        hash: crate::hex(&hash.finalize()),
        bytes: file_bytes,
        hits,
    })
}
/// Read-only scan. A capability directory prevents symlink/path escapes; no archive extraction.
fn rules_of<'a>(matches: &Matches<'a>) -> &'a VerifiedRules {
    matches.rules
}
/// A domain or address published only for monitoring apps (parental control,
/// location sharing), found in a file's text: other apps carry these
/// services' addresses (Microsoft's apps name Family Safety's sign-in
/// service), so the text says nothing about the monitoring app itself. The
/// app is found by its identifier, and its traffic by the network checks.
fn monitoring_address_only(rules: &VerifiedRules, kind: &Kind, value: &str) -> bool {
    match kind {
        Kind::Domain => {
            let found = rules.domain_matches(value);
            !found.is_empty() && found.iter().all(|(rule, _)| rule.watchware())
        }
        Kind::Ip => {
            let found = rules.matches(Kind::Ip, value);
            !found.is_empty() && found.iter().all(|rule| rule.watchware())
        }
        _ => false,
    }
}
pub fn scan_directory(
    root: &Path,
    device: &str,
    rules: &VerifiedRules,
    cancel: &AtomicBool,
    // Files reviewed so far and the files there are to review.
    progress: impl Fn(u64, u64),
) -> Result<Report, String> {
    if !["ios", "android"].contains(&device) {
        return Err("invalid_device".into());
    }
    let root = root.canonicalize().map_err(|_| "evidence_unavailable")?;
    if !root.is_dir() {
        return Err("evidence_not_directory".into());
    }
    let dir = cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority())
        .map_err(|_| "evidence_unavailable")?;
    let mut report = Report::new(device, rules.version());
    let mut matches = Matches::new(rules);
    let mut total = 0;
    let mut skipped = 0;
    let started = Instant::now();
    let deadline = started + DURATION_LIMIT;
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    // Enumerate first (bounded), then hash and tokenize files in parallel.
    let mut files = Vec::new();
    for (index, entry) in walkdir::WalkDir::new(&root)
        .follow_links(false)
        .max_depth(40)
        .into_iter()
        .enumerate()
    {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        if index >= ENTRY_LIMIT || Instant::now() > deadline {
            skipped += 1;
            break;
        }
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        if entry.file_type().is_dir() {
            continue;
        }
        if !entry.file_type().is_file() {
            skipped += 1;
            continue;
        }
        match entry.path().strip_prefix(&root) {
            Ok(relative) => files.push(relative.to_path_buf()),
            Err(_) => skipped += 1,
        }
    }
    let workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2)
        .clamp(1, 8);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done = std::sync::atomic::AtomicU64::new(0);
    let results: std::sync::Mutex<Vec<(usize, Option<FileResult>)>> =
        std::sync::Mutex::new(Vec::with_capacity(files.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= files.len() || cancel.load(Ordering::Relaxed) {
                    break;
                }
                let result = examine(&dir, &files[i], rules, cancel, deadline);
                done.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut all) = results.lock() {
                    all.push((i, result));
                }
            });
        }
        // Progress stays on the calling thread; workers only count.
        let to_review = files.len() as u64;
        progress(0, to_review);
        let mut reported = 0;
        while done.load(Ordering::Relaxed) < to_review && !cancel.load(Ordering::Relaxed) {
            let now = done.load(Ordering::Relaxed);
            if now != reported {
                progress(now, to_review);
                reported = now;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".into());
    }
    let mut results = results.into_inner().map_err(|_| "scan_failed")?;
    // Deterministic findings regardless of worker scheduling.
    results.sort_unstable_by_key(|(i, _)| *i);
    for (_, result) in results {
        let Some(result) = result else {
            skipped += 1;
            continue;
        };
        total += result.bytes;
        matches.inspect(
            &mut report,
            Kind::Sha256,
            &result.hash,
            &result.artifact,
            None,
        );
        // A file naming many different known spyware addresses is a list of
        // them, such as a security app's or content blocker's block list,
        // not traces of an infection: one review point instead of one
        // finding per address.
        let distinct: std::collections::BTreeSet<&str> =
            result.hits.iter().map(|(_, v)| v.as_str()).collect();
        if distinct.len() >= LIST_HITS {
            if report.findings.len() < 500 {
                let sample: Vec<&str> = distinct.iter().take(3).copied().collect();
                report.findings.push(crate::extractions::finding(
                    "enigm.heuristic.indicator_list",
                    "indicator_list",
                    "low",
                    &format!(
                        "{}: {} different known spyware domains or addresses in one file (for example {})",
                        result.artifact,
                        distinct.len(),
                        sample.join(", ")
                    ),
                    None,
                    "Review point: a file that lists many known spyware addresses is usually the block list of a security app or content blocker, not a trace of an infection.",
                    "If you do not recognise the app this file belongs to, ask an expert to review the phone.",
                ));
            }
        } else {
            for (kind, value) in result.hits {
                if monitoring_address_only(rules_of(&matches), &kind, &value) {
                    continue;
                }
                matches.inspect(&mut report, kind, &value, &result.artifact, None);
            }
        }
        report.artifacts_analyzed += 1;
    }
    progress(report.artifacts_analyzed, files.len() as u64);
    report.check("local_indicators","completed",&format!("{} files read; {} bytes examined; {} inaccessible, special or limit-reached entries omitted.",report.artifacts_analyzed,total,skipped));
    if skipped > 0 {
        report.check("artifact_coverage","skipped","Some artifacts were not analyzed. Hashes stream without a file-size or total-volume cap. Text tokenization: 2 MiB per file; entry limit: 1000000; depth: 40; duration: 60 minutes.")
    }
    report.limitations.push("Binary artifact interpretation requires MVT or a compatible parser. Generic text matching does not interpret encrypted backups, SQLite records, protobuf or compressed archives.".into());
    if matches.truncated {
        report.check(
            "finding_limit",
            "skipped",
            "Only the first 500 deduplicated findings are included.",
        )
    }
    report.finish();
    Ok(report)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scans_real_files_without_substring_false_positives() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("urls.txt"),"https://indicator.invalid/path https://notindicator.invalid https://indicator.invalid.attacker.invalid cdn.indicator.invalid").unwrap();
        let (bytes, key) = crate::rules::tests::fixture(1000);
        let rules = VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap();
        let report = scan_directory(
            root.path(),
            "ios",
            &rules,
            &AtomicBool::new(false),
            |_, _| {},
        )
        .unwrap();
        assert_eq!(report.artifacts_analyzed, 1);
        assert_eq!(report.findings.len(), 2);
        assert!(report.findings.iter().any(|f| f
            .evidence
            .ends_with("cdn.indicator.invalid (subdomain of indicator.invalid)")));
        assert!(!report
            .findings
            .iter()
            .any(|f| f.evidence.contains("notindicator") || f.evidence.contains("attacker")));
    }
    #[test]
    fn a_monitoring_service_named_in_a_file_is_not_a_finding() {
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
                r.kind == Kind::Domain && r.family().is_some_and(|f| f.ends_with("(stalkerware)"))
            })
            .unwrap()
            .value
            .clone();
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("signin.json"),
            "{\"url\": \"https://onboardingaggregator.family.microsoft.com/v1\"}",
        )
        .unwrap();
        std::fs::write(
            root.path().join("c2.txt"),
            format!("https://{stalkerware}/x"),
        )
        .unwrap();
        let report = scan_directory(
            root.path(),
            "ios",
            &rules,
            &AtomicBool::new(false),
            |_, _| {},
        )
        .unwrap();
        assert!(!report
            .findings
            .iter()
            .any(|f| f.evidence.contains("family.microsoft.com")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.evidence.contains(&stalkerware)));
    }
    #[test]
    fn the_same_indicator_in_several_files_is_one_finding() {
        let root = tempfile::tempdir().unwrap();
        for name in ["a.txt", "b.txt", "c.txt"] {
            std::fs::write(root.path().join(name), "https://indicator.invalid/x").unwrap();
        }
        let (bytes, key) = crate::rules::tests::fixture(1000);
        let rules = VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap();
        let report = scan_directory(
            root.path(),
            "ios",
            &rules,
            &AtomicBool::new(false),
            |_, _| {},
        )
        .unwrap();
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(
            report.findings[0]
                .evidence
                .ends_with("; seen 2 more time(s)"),
            "{}",
            report.findings[0].evidence
        );
    }
    #[test]
    fn a_block_list_of_known_addresses_is_one_review_point() {
        let root = tempfile::tempdir().unwrap();
        let list: Vec<String> = (0..12).map(|i| format!("h{i}.indicator.invalid")).collect();
        std::fs::write(root.path().join("blocklist.txt"), list.join("\n")).unwrap();
        std::fs::write(
            root.path().join("history.txt"),
            "https://indicator.invalid/x",
        )
        .unwrap();
        let (bytes, key) = crate::rules::tests::fixture(1000);
        let rules = VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap();
        let report = scan_directory(
            root.path(),
            "ios",
            &rules,
            &AtomicBool::new(false),
            |_, _| {},
        )
        .unwrap();
        let lists: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == "enigm.heuristic.indicator_list")
            .collect();
        assert_eq!(lists.len(), 1);
        assert!(lists[0]
            .evidence
            .starts_with("blocklist.txt: 12 different known spyware"));
        assert_eq!(lists[0].confidence, "low");
        // A single mention elsewhere is still a match.
        assert!(report
            .findings
            .iter()
            .any(|f| f.evidence == "history.txt: indicator.invalid"));
        assert_eq!(report.findings.len(), 2);
    }
    #[test]
    fn large_files_are_hashed_without_loading_their_entire_content() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("large-database.sqlite");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(33 * 1024 * 1024).unwrap();
        drop(file);
        let (bytes, key) = crate::rules::tests::fixture(1000);
        let rules = VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap();
        let report = scan_directory(
            root.path(),
            "ios",
            &rules,
            &AtomicBool::new(false),
            |_, _| {},
        )
        .unwrap();
        assert_eq!(report.artifacts_analyzed, 1);
        assert!(!report
            .checks
            .iter()
            .any(|check| check.id == "artifact_coverage"));
        assert!(report
            .checks
            .iter()
            .any(|check| check.detail.contains("34603008 bytes examined")));
    }
    #[test]
    fn cancellation_never_produces_clean_report() {
        let root = tempfile::tempdir().unwrap();
        let (bytes, key) = crate::rules::tests::fixture(1000);
        let rules = VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap();
        assert_eq!(
            scan_directory(
                root.path(),
                "ios",
                &rules,
                &AtomicBool::new(true),
                |_, _| {}
            )
            .unwrap_err(),
            "cancelled"
        );
    }
    #[cfg(unix)]
    #[test]
    fn ignores_symlinks_to_private_files() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), "indicator.invalid").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("escape")).unwrap();
        let (bytes, key) = crate::rules::tests::fixture(1000);
        let rules = VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap();
        let report = scan_directory(
            root.path(),
            "android",
            &rules,
            &AtomicBool::new(false),
            |_, _| {},
        )
        .unwrap();
        assert_eq!(report.artifacts_analyzed, 0);
        assert!(report.findings.is_empty());
    }
}
