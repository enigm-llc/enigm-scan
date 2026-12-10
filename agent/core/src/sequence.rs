//! The order of the iPhone's own evidence. A zero-click attack through
//! Messages leaves its signs in sequence: a service that reads incoming
//! messages crashes on a crafted attachment, or the attachment is deleted,
//! and then code that iOS never runs appears (NICKNAME, iVerify 2025;
//! FORCEDENTRY and BLASTPASS, Citizen Lab; Pegasus, Amnesty 2021). Each sign
//! is already a finding with its time; this links those that follow each
//! other in that order, so whoever reads the report sees the sequence.
//! It never raises severity or confidence: each finding keeps its own.
use crate::model::Report;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// Signs that something reached Messages: a crash of a service that parses
/// incoming messages, an attachment built to exploit a decoder, attachments
/// deleted right after.
const DELIVERY: &[&str] = &[
    "enigm.heuristic.ios_message_parser_crashes",
    "enigm.heuristic.ios_pointer_authentication_crash",
    "enigm.behavior.ios_disguised_attachment",
    "enigm.heuristic.ios_messages_cleared",
];
/// Code that iOS and App Store apps never run (detections only).
const EXECUTION: &[&str] = &[
    "enigm.behavior.ios_process_unusual_location",
    "enigm.behavior.ios_staged_service_without_apple_signature",
    "enigm.behavior.ios_code_outside_loaded_images",
    "enigm.behavior.ios_process_started_by_app",
    "enigm.behavior.ios_code_signing_bypassed",
    "enigm.behavior.ios_library_unusual_location",
    "enigm.behavior.ios_app_with_system_signature",
];
/// The code's time is often when it was seen (a restart in shutdown.log, the
/// sysdiagnose), which can be days after the attack, but not before it.
const BEFORE: i64 = 3600;
const AFTER: i64 = 7 * 86400;
const MAX_LINKS: usize = 20;

fn time(value: Option<&str>) -> Option<i64> {
    OffsetDateTime::parse(value?, &Rfc3339)
        .ok()
        .map(|t| t.unix_timestamp())
}

/// A pointer authentication crash counts only in a service that parses
/// Messages: the same finding covers web content, media and the radios.
fn in_messages(finding: &crate::model::Finding) -> bool {
    finding.rule != "enigm.heuristic.ios_pointer_authentication_crash"
        || finding
            .subject
            .as_deref()
            .and_then(|s| s.strip_prefix("process "))
            .and_then(|path| path.rsplit('/').next())
            .is_some_and(crate::ios_diagnostics::message_parser)
}

pub fn link(report: &mut Report) {
    if report.device != "ios" {
        return;
    }
    let timed = |rules: &[&str]| -> Vec<(usize, i64)> {
        report
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| rules.contains(&f.rule.as_str()) && in_messages(f))
            .filter_map(|(i, f)| Some((i, time(f.timestamp.as_deref())?)))
            .collect()
    };
    let (delivered, executed) = (timed(DELIVERY), timed(EXECUTION));
    // Every pair is counted; the notes are limited to the first ones.
    let mut links = Vec::new();
    let mut total = 0;
    for &(first, at) in &delivered {
        for &(then, seen) in &executed {
            if (-BEFORE..=AFTER).contains(&(seen - at)) {
                total += 1;
                if links.len() < MAX_LINKS {
                    links.push((first, then));
                }
            }
        }
    }
    for &(first, then) in &links {
        let (a, b) = (
            report.findings[first].id.clone(),
            report.findings[then].id.clone(),
        );
        let (ta, tb) = (
            report.findings[first].timestamp.clone().unwrap_or_default(),
            report.findings[then].timestamp.clone().unwrap_or_default(),
        );
        for (index, other, other_time) in [(first, &b, &tb), (then, &a, &ta)] {
            report.findings[index].limitations.push(format!(
                "In sequence with {other} ({other_time}): a sign in Messages followed by code that iOS does not run, the order of a zero-click attack. Severity and confidence were not increased."
            ));
        }
    }
    let status = if delivered.is_empty() || executed.is_empty() {
        "skipped"
    } else {
        "completed"
    };
    report.check(
        "attack_sequence",
        status,
        &format!(
            "{total} sequences of a sign in Messages followed within a week by code that iOS does not run. Signs without a time are not ordered; no sequence does not rule out spyware."
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Finding;

    fn finding(id: &str, rule: &str, at: Option<&str>) -> Finding {
        Finding {
            id: id.into(),
            category: "x".into(),
            source: "https://github.com/enigm-llc/enigm-scan".into(),
            evidence: "x".into(),
            severity: "high".into(),
            confidence: "medium".into(),
            timestamp: at.map(str::to_owned),
            rule: rule.into(),
            rule_version: "1".into(),
            limitations: vec![],
            recommendation: String::new(),
            subject: None,
            techniques: Vec::new(),
        }
    }

    #[test]
    fn links_a_sign_in_messages_to_code_that_follows_it() {
        let mut report = Report::new("ios", 1);
        report.findings = vec![
            finding("crash", DELIVERY[0], Some("2026-11-20T10:00:00Z")),
            // Seen at a restart three days later: linked.
            finding("implant", EXECUTION[0], Some("2026-11-23T08:00:00Z")),
            // Before the crash: not part of this sequence.
            finding("earlier", EXECUTION[1], Some("2026-11-19T08:00:00Z")),
            // Two weeks later: too far apart.
            finding("later", EXECUTION[2], Some("2026-12-04T10:00:00Z")),
            // No time: never ordered.
            finding("untimed", EXECUTION[3], None),
        ];
        link(&mut report);
        let notes = |id: &str| {
            report
                .findings
                .iter()
                .find(|f| f.id == id)
                .unwrap()
                .limitations
                .clone()
        };
        assert_eq!(notes("crash").len(), 1);
        assert!(notes("crash")[0].starts_with("In sequence with implant (2026-11-23T08:00:00Z)"));
        assert!(notes("implant")[0].starts_with("In sequence with crash (2026-11-20T10:00:00Z)"));
        for id in ["earlier", "later", "untimed"] {
            assert!(notes(id).is_empty(), "{id}");
        }
        assert!(report.findings.iter().all(|f| f.severity == "high"));
        let check = report
            .checks
            .iter()
            .find(|c| c.id == "attack_sequence")
            .unwrap();
        assert_eq!(check.status, "completed");
        assert!(check.detail.starts_with("1 sequences"));
    }

    #[test]
    fn a_pointer_authentication_crash_counts_only_in_messages() {
        let crash = |subject: &str| {
            let mut f = finding(subject, DELIVERY[1], Some("2026-11-20T10:00:00Z"));
            f.subject = Some(format!("process {subject}"));
            f
        };
        let mut report = Report::new("ios", 1);
        report.findings = vec![
            crash("/System/Library/PrivateFrameworks/WebKit.framework/XPCServices/com.apple.WebKit.WebContent.xpc/com.apple.WebKit.WebContent"),
            crash("/usr/sbin/bluetoothd"),
            crash("/System/Library/PrivateFrameworks/IMCore.framework/imagent.app/imagent"),
            finding("implant", EXECUTION[0], Some("2026-11-20T12:00:00Z")),
        ];
        link(&mut report);
        assert!(report.findings[0].limitations.is_empty());
        assert!(report.findings[1].limitations.is_empty());
        assert_eq!(report.findings[2].limitations.len(), 1);
        assert!(report.checks[0].detail.starts_with("1 sequences"));
    }

    #[test]
    fn counts_every_sequence_beyond_the_notes() {
        let mut report = Report::new("ios", 1);
        for i in 0..5 {
            report.findings.push(finding(
                &format!("c{i}"),
                DELIVERY[0],
                Some("2026-11-20T10:00:00Z"),
            ));
        }
        for i in 0..5 {
            report.findings.push(finding(
                &format!("x{i}"),
                EXECUTION[0],
                Some("2026-11-21T10:00:00Z"),
            ));
        }
        link(&mut report);
        assert!(report.checks[0].detail.starts_with("25 sequences"));
        let notes: usize = report.findings.iter().map(|f| f.limitations.len()).sum();
        assert_eq!(notes, 2 * MAX_LINKS);
    }

    #[test]
    fn needs_both_kinds_of_sign_and_an_iphone() {
        let mut report = Report::new("ios", 1);
        report.findings = vec![finding("crash", DELIVERY[0], Some("2026-11-20T10:00:00Z"))];
        link(&mut report);
        assert_eq!(report.checks[0].status, "skipped");
        let mut android = Report::new("android", 1);
        android.findings = vec![
            finding("a", DELIVERY[0], Some("2026-11-20T10:00:00Z")),
            finding("b", EXECUTION[0], Some("2026-11-20T11:00:00Z")),
        ];
        link(&mut android);
        assert!(android.checks.is_empty());
    }
}
