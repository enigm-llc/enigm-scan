//! MITRE ATT&CK for Mobile techniques of Scan's own findings, so that an
//! expert reading the report can place each one in the shared vocabulary of
//! mobile threats. Each technique follows from what the finding itself says:
//! an app with no launcher icon suppresses its icon, one with an enabled
//! accessibility service abuses accessibility features. A finding whose
//! technique would be a guess gets none. Findings from published indicators
//! name a family, not a technique, and get none either.
//!
//! Technique IDs are those of ATT&CK v20.1 (Mobile). ATT&CK® is a registered
//! trademark of The MITRE Corporation.
use crate::model::{Finding, Report};

/// Techniques every finding of a rule shows.
const BY_RULE: &[(&str, &[&str])] = &[
    ("enigm.behavior.android_hidden_app", &["T1628"]),
    ("enigm.behavior.android_unlisted_app_process", &["T1628"]),
    ("enigm.behavior.android_root_in_app_sandbox", &["T1404"]),
    (
        "enigm.behavior.android_system_process_from_writable_storage",
        &["T1404"],
    ),
    ("enigm.behavior.android_privileged_temp_files", &["T1404"]),
    ("enigm.behavior.android_repackaged_app", &["T1655"]),
    (
        "enigm.heuristic.android_protection_disabled",
        &["T1629.003"],
    ),
    ("enigm.behavior.ios_disguised_attachment", &["T1664"]),
    ("enigm.heuristic.ios_message_parser_crashes", &["T1664"]),
    (
        "enigm.heuristic.ios_pointer_authentication_crash",
        &["T1664"],
    ),
    ("enigm.heuristic.ios_messages_cleared", &["T1630.002"]),
    ("enigm.heuristic.ios_disguised_program", &["T1655.001"]),
    ("enigm.behavior.ios_code_outside_loaded_images", &["T1631"]),
    ("enigm.heuristic.ios_code_outside_loaded_images", &["T1631"]),
    ("enigm.behavior.ios_code_signing_bypassed", &["T1632.001"]),
    ("enigm.behavior.ios_app_with_system_signature", &["T1632"]),
    (
        "enigm.behavior.ios_staged_service_without_apple_signature",
        &["T1655.001"],
    ),
    ("enigm.heuristic.ios_configuration_profile", &["T1632"]),
    ("enigm.heuristic.suspicious_link", &["T1660"]),
    ("enigm.heuristic.network_beacon", &["T1437"]),
    ("enigm.heuristic.suspicious_hosting", &["T1481"]),
];

/// Techniques of the behaviour findings on Android apps, from the facts their
/// evidence lists (`behavior::describe`).
const BY_FACT: &[(&str, &str)] = &[
    ("no icon in the app launcher", "T1628.001"),
    (
        "its name imitates an Android or manufacturer component",
        "T1655.001",
    ),
    ("its name uses system-like words", "T1655.001"),
    ("accessibility service enabled", "T1453"),
    ("notification access", "T1517"),
    ("device administrator", "T1626.001"),
    ("keyboard enabled", "T1417.001"),
    ("default SMS app", "T1636.004"),
    ("always-on VPN", "T1638"),
    ("used the microphone while not on screen", "T1429"),
    ("used the camera while not on screen", "T1512"),
    ("recorded the screen while not on screen", "T1513"),
    ("used location while not on screen", "T1430"),
];
const BY_FACT_RULES: &[&str] = &[
    "enigm.behavior.android_spyware_profile",
    "enigm.heuristic.android_surveillance_capabilities",
];

fn techniques(finding: &Finding) -> Vec<String> {
    let mut found: Vec<String> = BY_RULE
        .iter()
        .filter(|(rule, _)| *rule == finding.rule)
        .flat_map(|(_, ids)| ids.iter().map(|id| id.to_string()))
        .collect();
    if BY_FACT_RULES.contains(&finding.rule.as_str()) {
        for (fact, id) in BY_FACT {
            if finding.evidence.contains(fact) && !found.iter().any(|f| f == id) {
                found.push(id.to_string());
            }
        }
    }
    found
}

/// Adds the techniques of each of Scan's own findings.
pub fn annotate(report: &mut Report) {
    for finding in &mut report.findings {
        finding.techniques = techniques(finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(rule: &str, evidence: &str) -> Finding {
        Finding {
            id: "x".into(),
            category: "x".into(),
            source: "https://github.com/enigm-llc/enigm-scan".into(),
            evidence: evidence.into(),
            severity: "high".into(),
            confidence: "medium".into(),
            timestamp: None,
            rule: rule.into(),
            rule_version: "1".into(),
            limitations: vec![],
            recommendation: String::new(),
            subject: None,
            techniques: vec![],
        }
    }

    #[test]
    fn each_technique_follows_from_what_the_finding_says() {
        let mut report = Report::new("android", 1);
        report.findings = vec![
            finding(
                "enigm.behavior.android_spyware_profile",
                "com.x: installed from an APK file, not from an app store; no icon in the app launcher; its name uses system-like words (service); accessibility service enabled (can read the screen and typing); notification access (can read messages and codes); used the microphone while not on screen 2 h ago",
            ),
            finding("enigm.behavior.android_hidden_app", "com.y: missing"),
            finding("mvt.indicator", "Pegasus domain"),
            finding("enigm.heuristic.ios_messages_cleared", "folders emptied"),
        ];
        annotate(&mut report);
        let ids = |i: usize| report.findings[i].techniques.clone();
        assert_eq!(
            ids(0),
            ["T1628.001", "T1655.001", "T1453", "T1517", "T1429"]
        );
        assert_eq!(ids(1), ["T1628"]);
        assert!(ids(2).is_empty());
        assert_eq!(ids(3), ["T1630.002"]);
    }

    #[test]
    fn every_rule_mapped_exists_in_the_engine() {
        // A renamed rule would silently lose its techniques.
        let sources = [
            include_str!("android_integrity.rs"),
            include_str!("android_processes.rs"),
            include_str!("behavior.rs"),
            include_str!("ios_backup.rs"),
            include_str!("ios_diagnostics.rs"),
            include_str!("ios_integrity.rs"),
            include_str!("extractions.rs"),
            include_str!("network.rs"),
            include_str!("links.rs"),
            include_str!("infrastructure.rs"),
            include_str!("android.rs"),
        ]
        .concat();
        for (rule, ids) in BY_RULE {
            assert!(sources.contains(&format!("\"{rule}\"")), "{rule}");
            assert!(!ids.is_empty());
        }
        for rule in BY_FACT_RULES {
            assert!(sources.contains(&format!("\"{rule}\"")), "{rule}");
        }
        // The facts as `behavior::describe` writes them; uses out of sight
        // are written as "used {what} while not on screen".
        let describe = include_str!("behavior.rs");
        for (fact, _) in BY_FACT {
            let written = match fact.strip_prefix("used ") {
                Some(rest) => rest.split(" while").next().unwrap_or(rest),
                None => fact,
            };
            assert!(describe.contains(written), "{fact}");
        }
        assert!(describe.contains("used {what} while not on screen"));
        assert!(describe.contains("recorded the screen while not on screen"));
    }
}
