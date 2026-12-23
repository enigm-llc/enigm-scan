//! Whether the phone is behind on security updates, from what Apple, Google
//! and CISA publish (signed in the indicator bundle, read offline). Not a
//! sign of spyware: a phone without the latest fixes is easier to attack,
//! and mercenary spyware uses exactly the vulnerabilities CISA lists.
use crate::{
    model::{bounded, Finding, Report},
    rules::{is_date, PlatformUpdates, VerifiedRules},
};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Android phones are usually a month or two behind Google's bulletin while
/// manufacturers adapt it: only a longer delay is reported.
const ANDROID_GRACE_DAYS: i64 = 90;

fn parts(version: &str) -> Vec<u32> {
    version
        .split('.')
        .map(|p| p.parse::<u32>().unwrap_or(0))
        .collect()
}
fn newer(a: &str, b: &str) -> bool {
    let (mut a, mut b) = (parts(a), parts(b));
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    a > b
}
fn days(date: &str) -> Option<i64> {
    let mut p = date.split('-').map(|x| x.parse::<i32>().ok());
    let (Some(Some(y)), Some(Some(m)), Some(Some(d))) = (p.next(), p.next(), p.next()) else {
        return None;
    };
    let month = time::Month::try_from(u8::try_from(m).ok()?).ok()?;
    let date = time::Date::from_calendar_date(y, month, u8::try_from(d).ok()?).ok()?;
    Some(i64::from(date.to_julian_day()))
}
const APPLE_RELEASES: &str = "https://support.apple.com/en-us/100100";
const ANDROID_BULLETINS: &str = "https://source.android.com/docs/security/bulletin/asb-overview";
fn review(
    source: &str,
    category: &str,
    evidence: &str,
    limitation: &str,
    recommendation: &str,
) -> Finding {
    let digest = Sha256::digest(format!("{category}\0{evidence}").as_bytes());
    Finding {
        id: format!("platform.{}", crate::hex(&digest))[..41].into(),
        category: category.into(),
        source: source.into(),
        evidence: bounded(evidence, 1800),
        severity: "low".into(),
        confidence: "high".into(),
        timestamp: None,
        rule: "enigm.heuristic.security_update".into(),
        rule_version: "1".into(),
        subject: Some("system".into()),
        techniques: Vec::new(),
        limitations: vec![limitation.into()],
        recommendation: recommendation.into(),
    }
}

/// The iPhone's version (MVT's `backup_info.json`, "Product Version")
/// compared with Apple's security releases.
pub fn ios(mvt_output: &Path, rules: &VerifiedRules, report: &mut Report) {
    let Some(updates) = rules.platform_updates() else {
        return;
    };
    let info = mvt_output.join("backup_info.json");
    let version = crate::ios_diagnostics::read_bounded(&info, 64 * 1024)
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|v| v["Product Version"].as_str().map(str::to_owned))
        .filter(|v| v.len() <= 16 && v.split('.').all(|p| p.parse::<u32>().is_ok()));
    let Some(version) = version else {
        return;
    };
    ios_version(&version, updates, report);
}

pub fn ios_version(version: &str, updates: &PlatformUpdates, report: &mut Report) {
    let major = parts(version)[0];
    let line_latest = updates
        .ios
        .iter()
        .filter(|r| r.security && parts(&r.version)[0] == major)
        .max_by(|a, b| {
            if newer(&a.version, &b.version) {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Less
            }
        });
    let installed = updates.ios.iter().find(|r| r.version == version);
    let Some(latest) = line_latest else {
        // A line newer than the list: iOS came out after these indicators.
        if !updates.ios.is_empty() && updates.ios.iter().all(|r| newer(version, &r.version)) {
            report.check(
                "ios_security_update",
                "completed",
                &format!("iOS {version} is installed, newer than every release in Apple's list when it was checked ({}).", updates.checked),
            );
            return;
        }
        // A line Apple's list no longer shows: older than every release it has.
        report.check(
            "ios_security_update",
            "completed",
            &format!("iOS {version} is installed, older than every security release Apple lists (checked {}).", updates.checked),
        );
        report.findings.push(review(
            APPLE_RELEASES,
            "outdated_system",
            &format!("iOS {version} no longer receives security updates from Apple"),
            "A phone without current security updates is easier to attack. This is not a sign of spyware.",
            "Update iOS in Settings, General, Software Update. If this iPhone cannot update any more, consider replacing it.",
        ));
        return;
    };
    if !newer(&latest.version, version) {
        report.check(
            "ios_security_update",
            "completed",
            &format!(
                "iOS {version} is installed: Apple's latest security release for this iOS version is iOS {} ({}; checked {}).",
                latest.version, latest.date, updates.checked
            ),
        );
        return;
    }
    let since = installed.map(|r| r.date.as_str());
    let exploited = since
        .map(|d| {
            updates
                .exploited
                .ios
                .iter()
                .filter(|c| c.added.as_str() > d)
                .count()
        })
        .unwrap_or(0);
    let count = if exploited > 0 {
        format!(" Since iOS {version} came out, CISA has listed {exploited} vulnerabilities of Apple's iPhone software that attackers exploit.")
    } else {
        String::new()
    };
    report.check(
        "ios_security_update",
        "completed",
        &format!(
            "iOS {version} is installed. Apple has published newer security updates: the latest for this iOS version is iOS {} ({}).{count} Checked {}.",
            latest.version, latest.date, updates.checked
        ),
    );
    report.findings.push(review(
        APPLE_RELEASES,
        "outdated_system",
        &format!(
            "iOS {version} is installed; Apple's latest security update for it is iOS {} ({}){}",
            latest.version,
            latest.date,
            if exploited > 0 {
                format!(", and {exploited} exploited vulnerabilities have been fixed since")
            } else {
                String::new()
            }
        ),
        "A phone without current security updates is easier to attack; mercenary spyware uses exactly such vulnerabilities. This is not a sign of spyware.",
        &format!("Update to iOS {} in Settings, General, Software Update.", latest.version),
    ));
}

/// Android's security patch level (`ro.build.version.security_patch`)
/// compared with Google's latest bulletin.
pub fn android(patch: Option<&str>, rules: &VerifiedRules, report: &mut Report) {
    let (Some(updates), Some(patch)) = (rules.platform_updates(), patch) else {
        return;
    };
    if !is_date(patch) {
        return;
    }
    android_patch(patch, updates, report);
}

pub fn android_patch(patch: &str, updates: &PlatformUpdates, report: &mut Report) {
    let latest = updates.android.latest_patch.as_str();
    let behind = match (days(latest), days(patch)) {
        (Some(l), Some(p)) => l - p,
        _ => return,
    };
    let exploited = updates
        .exploited
        .android
        .iter()
        .filter(|c| c.added.as_str() > patch)
        .count();
    if behind <= ANDROID_GRACE_DAYS {
        report.check(
            "android_security_update",
            "completed",
            &format!(
                "Security patch {patch}: up to date or within {ANDROID_GRACE_DAYS} days of Google's latest bulletin ({latest}; checked {}).",
                updates.checked
            ),
        );
        return;
    }
    let count = if exploited > 0 {
        format!(" Since then CISA has listed {exploited} vulnerabilities of Android phones that attackers exploit.")
    } else {
        String::new()
    };
    report.check(
        "android_security_update",
        "completed",
        &format!(
            "Security patch {patch}, {} days older than Google's latest bulletin ({latest}).{count} Checked {}.",
            behind, updates.checked
        ),
    );
    report.findings.push(review(
        ANDROID_BULLETINS,
        "outdated_system",
        &format!(
            "Security patch {patch}, {behind} days older than Google's latest bulletin ({latest}){}",
            if exploited > 0 {
                format!(", and {exploited} exploited vulnerabilities have been fixed since")
            } else {
                String::new()
            }
        ),
        "A phone without current security updates is easier to attack; mercenary spyware uses exactly such vulnerabilities. This is not a sign of spyware. Manufacturers publish Google's fixes with some delay.",
        "Install the pending updates in Settings, System, Software update. If the manufacturer no longer publishes any, consider replacing the phone.",
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{AndroidBulletin, Exploited, ExploitedCve, IosRelease};

    fn updates() -> PlatformUpdates {
        let release = |version: &str, date: &str| IosRelease {
            version: version.into(),
            date: date.into(),
            security: true,
        };
        PlatformUpdates {
            checked: "2026-11-28".into(),
            ios: vec![
                release("27.2.1", "2026-11-09"),
                release("26.7.3", "2026-11-09"),
                release("26.7.2", "2026-10-26"),
                release("26.0.1", "2025-09-29"),
            ],
            android: AndroidBulletin {
                latest_patch: "2026-11-05".into(),
            },
            exploited: Exploited {
                ios: vec![
                    ExploitedCve {
                        cve: "CVE-2026-1".into(),
                        added: "2026-01-10".into(),
                    },
                    ExploitedCve {
                        cve: "CVE-2025-1".into(),
                        added: "2025-01-10".into(),
                    },
                ],
                android: vec![ExploitedCve {
                    cve: "CVE-2026-2".into(),
                    added: "2026-06-01".into(),
                }],
            },
        }
    }

    #[test]
    fn an_iphone_behind_its_line_gets_one_review_point_with_the_version_to_install() {
        let mut report = Report::new("ios", 1);
        ios_version("26.0.1", &updates(), &mut report);
        assert_eq!(report.findings.len(), 1);
        let f = &report.findings[0];
        assert_eq!(f.rule, "enigm.heuristic.security_update");
        assert!(
            f.evidence.contains("iOS 26.7.3 (2026-11-09)"),
            "{}",
            f.evidence
        );
        assert!(
            f.evidence.contains("1 exploited vulnerabilities"),
            "{}",
            f.evidence
        );
        assert_eq!(
            f.recommendation,
            "Update to iOS 26.7.3 in Settings, General, Software Update."
        );
        // Up to date in its line, even with a newer major version out.
        let mut report = Report::new("ios", 1);
        ios_version("26.7.3", &updates(), &mut report);
        assert!(report.findings.is_empty());
        assert_eq!(report.checks[0].id, "ios_security_update");
        // A version Apple no longer lists at all.
        let mut report = Report::new("ios", 1);
        ios_version("15.8.1", &updates(), &mut report);
        assert!(report.findings[0].evidence.contains("no longer receives"));
        // One that came out after the list was made is not an old one.
        let mut report = Report::new("ios", 1);
        ios_version("28.0", &updates(), &mut report);
        assert!(report.findings.is_empty());
        assert!(report.checks[0].detail.contains("newer than every release"));
    }

    #[test]
    fn android_is_reported_only_when_months_behind_the_bulletin() {
        let mut report = Report::new("android", 1);
        android_patch("2026-09-05", &updates(), &mut report);
        assert!(report.findings.is_empty());
        let mut report = Report::new("android", 1);
        android_patch("2026-01-05", &updates(), &mut report);
        assert_eq!(report.findings.len(), 1);
        assert!(
            report.findings[0].evidence.contains("304 days older"),
            "{}",
            report.findings[0].evidence
        );
        assert!(report.findings[0].evidence.contains("1 exploited"));
    }
}
