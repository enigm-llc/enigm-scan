//! Detection corpus: whole cases, each a folder under `tests/corpus/`, run
//! through the same analyses the app runs, with the indicators the app ships.
//! Cases of phones with known spyware must give the detections they list;
//! cases of ordinary phones must give no finding beyond the ones they list.
//! Every false alarm we correct becomes a case here, so it cannot return.
//!
//! A case folder holds `case.json` and any of:
//! - `evidence/`: files of the phone's copy (text is searched for indicators);
//! - `inventory.json`: an Android inventory as the app reads it over ADB;
//! - `diagnostics/`: iPhone crash reports and shutdown.log;
//! - `mvt/`: MVT's JSON results (links, browsing history, profiles, data
//!   usage, the backup's manifest and Messages attachments);
//! - `backup/`: files of the iPhone backup, named by their ID as in a backup.
//!
//! `case.json`: `device` (`ios` or `android`), `about`, `inputs` (every file
//! of the case, so a file missing from a checkout fails instead of making the
//! case pass with nothing to analyse), `expect` (findings
//! that must appear) and `allow` (findings that may appear). Each entry is
//! `rule prefix` or `rule prefix | text in the evidence`, or `category:` and
//! a category prefix instead of the rule prefix. Any finding not
//! matched by `expect` or `allow` fails the case.
use enigm_scan_core::{
    android, extractions, ios_diagnostics, model::Report, rules::VerifiedRules, scan,
};
use std::{path::Path, sync::atomic::AtomicBool};

const KEYS: &[u8] = include_bytes!("../../../src-tauri/resources/intelligence/trusted-keys.bin");
const BUNDLE: &[u8] = include_bytes!("../../../src-tauri/resources/intelligence/bundle-v3.json");
const RELEASE: &[u8] = include_bytes!("../../../intelligence/release.json");

fn shipped_rules() -> VerifiedRules {
    let release: serde_json::Value = serde_json::from_slice(RELEASE).unwrap();
    // Verified as of its signing, so the corpus does not depend on today's date.
    VerifiedRules::verify(
        BUNDLE,
        KEYS,
        release["issuedAt"].as_i64().unwrap(),
        release["version"].as_u64().unwrap(),
    )
    .unwrap()
}

struct Pattern {
    rule: String,
    evidence: Option<String>,
}
impl Pattern {
    fn parse(text: &str) -> Self {
        let (rule, evidence) = match text.split_once('|') {
            Some((rule, evidence)) => (rule.trim(), Some(evidence.trim().to_string())),
            None => (text.trim(), None),
        };
        Self {
            rule: rule.into(),
            evidence,
        }
    }
    fn matches(&self, finding: &enigm_scan_core::model::Finding) -> bool {
        // `category:<prefix>` matches the finding's category instead of its rule.
        let subject = match self.rule.strip_prefix("category:") {
            Some(category) => finding.category.starts_with(category),
            None => finding.rule.starts_with(&self.rule),
        };
        subject
            && self
                .evidence
                .as_ref()
                .is_none_or(|e| finding.evidence.contains(e.as_str()))
    }
}

fn run(case: &Path, rules: &VerifiedRules) -> Report {
    let spec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(case.join("case.json")).unwrap()).unwrap();
    let device = spec["device"].as_str().unwrap();
    let evidence = case.join("evidence");
    let mut report = if evidence.is_dir() {
        scan::scan_directory(&evidence, device, rules, &AtomicBool::new(false), |_, _| {}).unwrap()
    } else {
        Report::new(device, rules.version())
    };
    if let Ok(bytes) = std::fs::read(case.join("inventory.json")) {
        let inventory: android::Inventory = serde_json::from_slice(&bytes).unwrap();
        android::analyze(&inventory, rules, &mut report);
    }
    // The analysis works on the phone's diagnostics as the app does, in a
    // folder of the session: it may delete or add files there.
    let session = tempfile::tempdir().unwrap();
    let diagnostics = session.path().join("diagnostics");
    if case.join("diagnostics").is_dir() {
        copy_tree(&case.join("diagnostics"), &diagnostics);
        ios_diagnostics::analyze(
            &diagnostics,
            true,
            rules,
            &mut report,
            &AtomicBool::new(false),
        );
    }
    if case.join("mvt").is_dir() {
        extractions::analyze(&case.join("mvt"), &mut report);
        extractions::file_names(&case.join("mvt"), rules, &mut report);
        if device == "ios" {
            enigm_scan_core::platform::ios(&case.join("mvt"), rules, &mut report);
            enigm_scan_core::ios_backup::analyze(
                &case.join("mvt"),
                &case.join("backup"),
                &diagnostics,
                &mut report,
            );
        }
    }
    report
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_tree(&path, &target);
        } else {
            std::fs::copy(&path, &target).unwrap();
        }
    }
}

/// Every file under `dir`, relative to it, with `/` separators.
fn walk(dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let relative = path.strip_prefix(dir).unwrap();
                let parts: Vec<_> = relative.iter().map(|p| p.to_string_lossy()).collect();
                files.push(parts.join("/"));
            }
        }
    }
    files
}

#[test]
fn detection_corpus() {
    let rules = shipped_rules();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut cases: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("case.json").is_file())
        .collect();
    cases.sort();
    assert!(!cases.is_empty());
    let mut failures = Vec::new();
    let (mut expected, mut found, mut unexpected) = (0, 0, 0);
    for case in &cases {
        let name = case.file_name().unwrap().to_string_lossy().to_string();
        let spec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(case.join("case.json")).unwrap()).unwrap();
        let list = |key: &str| -> Vec<Pattern> {
            spec[key]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|v| Pattern::parse(v.as_str().unwrap()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut inputs: Vec<String> = spec["inputs"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_str().unwrap().to_string()).collect())
            .unwrap_or_default();
        inputs.sort();
        let mut present: Vec<String> = walk(case)
            .into_iter()
            .filter(|p| p != "case.json")
            .collect();
        present.sort();
        if inputs.is_empty() || inputs != present {
            failures.push(format!(
                "{name}: inputs {inputs:?} but the folder holds {present:?}"
            ));
            continue;
        }
        let (expect, allow) = (list("expect"), list("allow"));
        let report = run(case, &rules);
        for pattern in &expect {
            expected += 1;
            if report.findings.iter().any(|f| pattern.matches(f)) {
                found += 1;
            } else {
                failures.push(format!(
                    "{name}: missing {}{}",
                    pattern.rule,
                    pattern
                        .evidence
                        .as_deref()
                        .map(|e| format!(" | {e}"))
                        .unwrap_or_default()
                ));
            }
        }
        for finding in &report.findings {
            if !expect.iter().chain(&allow).any(|p| p.matches(finding)) {
                unexpected += 1;
                failures.push(format!(
                    "{name}: unexpected {} | {}",
                    finding.rule, finding.evidence
                ));
            }
        }
    }
    println!(
        "detection corpus: {} cases, {found} of {expected} expected findings, {unexpected} unexpected",
        cases.len()
    );
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// How a finding was reached: from a published indicator, or from Enigm's own
/// analysis, which needs no indicator and so also applies to spyware nobody
/// has described. Own detections and review points are kept apart.
fn origin(rule: &str) -> &'static str {
    if rule.starts_with("enigm.heuristic.") {
        "review"
    } else if rule.starts_with("enigm.") || rule.starts_with("apple.") {
        "own"
    } else {
        "indicator"
    }
}

/// Coverage without indicators: of the cases of phones with spyware, how many
/// Enigm's own analysis detects, how many only reach a review point, and how
/// many only an indicator catches. Written to `target/corpus-coverage.md`, and
/// held to `tests/corpus/coverage.json` so it can only grow.
#[test]
fn coverage_without_indicators() {
    let rules = shipped_rules();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut cases: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("case.json").is_file())
        .collect();
    cases.sort();
    let baseline: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("coverage.json")).unwrap()).unwrap();
    // Cases that expect a finding on a phone without spyware: a review point
    // such as being behind on updates. They are not counted.
    let ordinary = baseline["ordinary"].as_object().unwrap();
    for name in ordinary.keys() {
        assert!(
            root.join(name).join("case.json").is_file(),
            "{name} is not a case"
        );
    }
    let mut rows = Vec::new();
    let (mut own, mut review, mut only_indicators) = (Vec::new(), Vec::new(), Vec::new());
    for case in &cases {
        let name = case.file_name().unwrap().to_string_lossy().to_string();
        let spec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(case.join("case.json")).unwrap()).unwrap();
        if spec["expect"].as_array().is_none_or(|a| a.is_empty()) || ordinary.contains_key(&name) {
            continue;
        }
        let report = run(case, &rules);
        let has = |kind: &str| report.findings.iter().any(|f| origin(&f.rule) == kind);
        let class = if has("own") {
            own.push(name.clone());
            "own analysis"
        } else if has("review") {
            review.push(name.clone());
            "review point only"
        } else {
            only_indicators.push(name.clone());
            "indicators only"
        };
        rows.push(format!("| {name} | {class} |"));
    }
    let total = own.len() + review.len() + only_indicators.len();
    let summary = format!(
        "# Detection corpus: coverage without indicators\n\n{total} cases of phones with spyware: {} detected by Enigm's own analysis, {} reach only a review point, {} need a published indicator.\n\n| Case | Without indicators |\n|---|---|\n{}\n",
        own.len(),
        review.len(),
        only_indicators.len(),
        rows.join("\n")
    );
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("corpus-coverage.md"), &summary).unwrap();
    println!("{summary}");
    // Cases detected without indicators must stay detected.
    let lost: Vec<_> = baseline["ownAnalysis"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .filter(|name| !own.iter().any(|o| o == name))
        .collect();
    assert!(
        lost.is_empty(),
        "no longer detected without indicators: {lost:?}"
    );
}
