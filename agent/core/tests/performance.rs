//! How fast the indicator scan reads a phone's copy, measured the same way
//! each time so a slower version shows. It builds a synthetic copy shaped
//! like an iPhone backup (many small property lists and text files, some
//! larger databases), scans it with the indicators the app ships and prints
//! files and megabytes per second. It is not run in CI:
//!
//!     cargo test --release --locked --test performance -- --ignored --nocapture
//!
//! `ENIGM_PERF_FILES` (default 20000) and `ENIGM_PERF_MB` (default 512) set
//! the copy's size.
use enigm_scan_core::{rules::VerifiedRules, scan};
use std::{io::Write, path::Path, sync::atomic::AtomicBool, time::Instant};

const KEYS: &[u8] = include_bytes!("../../../src-tauri/resources/intelligence/trusted-keys.bin");
const BUNDLE: &[u8] = include_bytes!("../../../src-tauri/resources/intelligence/bundle-v3.json");
const RELEASE: &[u8] = include_bytes!("../../../intelligence/release.json");

fn shipped_rules() -> VerifiedRules {
    let release: serde_json::Value = serde_json::from_slice(RELEASE).unwrap();
    VerifiedRules::verify(
        BUNDLE,
        KEYS,
        release["issuedAt"].as_i64().unwrap(),
        release["version"].as_u64().unwrap(),
    )
    .unwrap()
}

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Deterministic filler text with the vocabulary of app data: hosts, paths,
/// identifiers. No indicator is planted, so the scan does its full work.
fn filler(seed: u64, bytes: usize) -> Vec<u8> {
    let words = [
        "https://api.example-cdn.net/v2/sync?id=",
        "com.example.app.preferences",
        "/var/mobile/Containers/Data/Application/",
        "<key>LastSyncDate</key><date>2026-11-20T10:00:00Z</date>",
        "SELECT ROWID, text, date FROM message WHERE",
        "user-agent: Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X)",
    ];
    let mut out = Vec::with_capacity(bytes + 128);
    let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    while out.len() < bytes {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.extend_from_slice(words[(state >> 33) as usize % words.len()].as_bytes());
        out.extend_from_slice(format!("{:x}\n", state >> 20).as_bytes());
    }
    out.truncate(bytes);
    out
}

fn build_copy(root: &Path, files: u64, total_mb: u64) -> u64 {
    let total = total_mb * 1024 * 1024;
    // A few large databases hold half the bytes, as Messages and WhatsApp do.
    let large = 8.min(files);
    let large_size = (total / 2) / large.max(1);
    let small_size = ((total / 2) / (files - large).max(1)).max(256);
    let mut written = 0;
    for i in 0..files {
        let dir = root.join(format!("{:02x}", i % 256));
        std::fs::create_dir_all(&dir).unwrap();
        let (name, size) = if i < large {
            (format!("db{i}.sqlite"), large_size)
        } else if i % 3 == 0 {
            (format!("prefs{i}.plist"), small_size)
        } else {
            (format!("data{i}.txt"), small_size)
        };
        let mut file = std::fs::File::create(dir.join(name)).unwrap();
        let body = filler(i, size as usize);
        file.write_all(&body).unwrap();
        written += body.len() as u64;
    }
    written
}

#[test]
#[ignore = "measures performance; run by hand"]
fn indicator_scan_throughput() {
    let files = setting("ENIGM_PERF_FILES", 20_000);
    let megabytes = setting("ENIGM_PERF_MB", 512);
    let rules = shipped_rules();
    // In the build folder: the system temporary folder may have a small quota.
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let built = Instant::now();
    let bytes = build_copy(dir.path(), files, megabytes);
    let build_seconds = built.elapsed().as_secs_f64();
    let started = Instant::now();
    let report = scan::scan_directory(
        dir.path(),
        "ios",
        &rules,
        &AtomicBool::new(false),
        |_, _| {},
    )
    .unwrap();
    let seconds = started.elapsed().as_secs_f64();
    let mb = bytes as f64 / 1024.0 / 1024.0;
    println!(
        "indicator scan: {files} files, {mb:.0} MB, {} rules, {seconds:.2} s ({:.0} files/s, {:.1} MB/s); copy built in {build_seconds:.1} s",
        rules.len(),
        files as f64 / seconds,
        mb / seconds
    );
    // Nothing was planted: any finding means the filler matched an indicator.
    assert!(
        report.findings.iter().all(|f| !f.rule.starts_with("mvt.")),
        "{:?}",
        report
            .findings
            .iter()
            .map(|f| &f.evidence)
            .collect::<Vec<_>>()
    );
}
