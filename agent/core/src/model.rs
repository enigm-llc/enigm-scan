use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Report {
    pub schema_version: u8,
    pub started_at: String,
    pub finished_at: String,
    pub device: String,
    pub artifacts_analyzed: u64,
    pub network_connections: u64,
    pub checks: Vec<Check>,
    pub findings: Vec<Finding>,
    pub limitations: Vec<String>,
    pub engines: Vec<Engine>,
    pub rule_bundle_version: String,
    pub cleanup: String,
    /// Every file where each indicator finding was seen (by finding ID),
    /// while the analysis runs: the report itself names the first.
    #[serde(skip)]
    pub places: std::collections::BTreeMap<String, Vec<String>>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub id: String,
    pub name: String,
    pub status: String,
    pub detail: String,
}
/// A finding with only what a test sets: its id, rule, evidence and time.
#[cfg(test)]
pub(crate) fn test_finding(id: &str, rule: &str, evidence: &str, at: Option<&str>) -> Finding {
    Finding {
        id: id.into(),
        category: "x".into(),
        source: "https://github.com/enigm-llc/enigm-scan".into(),
        evidence: evidence.into(),
        severity: "high".into(),
        confidence: "medium".into(),
        timestamp: at.map(str::to_owned),
        rule: rule.into(),
        rule_version: "1".into(),
        limitations: vec![],
        recommendation: String::new(),
        subject: None,
        techniques: vec![],
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub category: String,
    pub source: String,
    pub evidence: String,
    pub severity: String,
    pub confidence: String,
    pub timestamp: Option<String>,
    pub rule: String,
    pub rule_version: String,
    pub limitations: Vec<String>,
    pub recommendation: String,
    /// The app, process or address the finding is about (`app com.x`,
    /// `process /path`), so that findings about the same one are shown
    /// together. Absent in reports of older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// MITRE ATT&CK for Mobile techniques the finding shows (`attack.rs`),
    /// such as `T1628.001`. Absent in reports of older versions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub techniques: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engine {
    pub name: String,
    pub version: String,
}
/// Marks the findings added since `from` as being about `subject`, unless
/// they already name one.
pub fn about(report: &mut Report, from: usize, subject: &str) {
    for finding in report.findings.iter_mut().skip(from) {
        if finding.subject.is_none() {
            finding.subject = Some(bounded(subject, 300));
        }
    }
}
pub fn timestamp() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}
pub fn bounded(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(limit)
        .collect()
}
impl Report {
    pub fn new(device: &str, bundle_version: u64) -> Self {
        Self {schema_version:1, started_at:timestamp(), finished_at:timestamp(), device:device.into(),
            artifacts_analyzed:0, network_connections:0, checks:vec![], findings:vec![],
            limitations:vec!["Only authorized, accessible artifacts were checked. No findings do not guarantee safety. A match is not a confirmed infection.".into()],
            engines:vec![Engine{name:"enigm-scan".into(),version:env!("CARGO_PKG_VERSION").into()}],
            rule_bundle_version:bundle_version.to_string(),cleanup:"not_started".into(),places:Default::default()}
    }
    pub fn check(&mut self, id: &str, status: &str, detail: &str) {
        // The app refuses a whole report over a status it does not know. One
        // that is not in the format is told as a check that did not work.
        let status = match status {
            "completed" | "skipped" | "unsupported" => status,
            _ => "failed",
        };
        self.checks.push(Check {
            id: id.into(),
            name: id.into(),
            status: status.into(),
            detail: bounded(detail, 1800),
        });
    }
    /// Findings with the same identifier say the same words about the same
    /// thing (two copies of one attachment, two processes of one program):
    /// they become one, which says how many times it was seen.
    pub fn join_repeats(&mut self) {
        let mut seen: std::collections::HashMap<String, usize> = Default::default();
        for finding in &self.findings {
            *seen.entry(finding.id.clone()).or_default() += 1;
        }
        self.findings.retain_mut(|finding| {
            let Some(times) = seen.remove(&finding.id) else {
                return false;
            };
            if times > 1 {
                let more = format!("; seen {} more time(s)", times - 1);
                finding.evidence = bounded(&finding.evidence, 1800 - more.len()) + &more;
            }
            true
        });
        // A check told twice counts once, by the time it went worst.
        let rank = |status: &str| match status {
            "completed" => 0,
            "skipped" => 1,
            "unsupported" => 2,
            _ => 3,
        };
        let mut checks: Vec<Check> = Vec::new();
        for check in self.checks.drain(..) {
            match checks.iter_mut().find(|c| c.id == check.id) {
                Some(kept) if rank(&check.status) > rank(&kept.status) => *kept = check,
                Some(_) => {}
                None => checks.push(check),
            }
        }
        self.checks = checks;
    }
    pub fn finish(&mut self) {
        self.join_repeats();
        self.finished_at = timestamp();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_check_has_a_status_of_the_format() {
        let mut report = Report::new("android", 1);
        for status in [
            "completed",
            "skipped",
            "unsupported",
            "failed",
            "partial",
            "",
        ] {
            report.check("x", status, "x");
        }
        let written: Vec<&str> = report.checks.iter().map(|c| c.status.as_str()).collect();
        assert_eq!(
            written,
            [
                "completed",
                "skipped",
                "unsupported",
                "failed",
                "failed",
                "failed"
            ]
        );
    }
    #[test]
    fn the_same_finding_twice_is_one() {
        let mut report = Report::new("ios", 1);
        for id in ["a", "b", "a", "a"] {
            report
                .findings
                .push(test_finding(id, "r", "pass.pkpass", None));
        }
        for status in ["completed", "skipped", "failed", "completed"] {
            report.check("twice", status, "");
        }
        report.finish();
        report.finish();
        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.checks[0].status, "failed");
        let seen: Vec<(&str, &str)> = report
            .findings
            .iter()
            .map(|f| (f.id.as_str(), f.evidence.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                ("a", "pass.pkpass; seen 2 more time(s)"),
                ("b", "pass.pkpass")
            ]
        );
    }
}
