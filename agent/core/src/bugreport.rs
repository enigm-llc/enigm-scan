//! The text files of an Android bug report compared with known spyware
//! addresses. The report is a ZIP of everything the phone logs about itself:
//! system and app logs, connections, crash dumps. MVT reads apps, permissions
//! and settings from it, but no addresses; a server that spyware contacted
//! can be named only here.
//!
//! The archive comes from the phone and may be hostile: it is inflated in
//! blocks, nothing is extracted to disk, and its size and time are bounded.
use crate::{
    addresses::{is_text, Addresses},
    apk::{central_directory, read_at, u16_at, u32_at},
    model::{bounded, Report},
    rules::{Kind, VerifiedRules},
    scan::{record_hits, Matches},
};
use miniz_oxide::{
    inflate::stream::{inflate, InflateState},
    DataFormat, MZError, MZFlush, MZStatus,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;
/// Real reports hold up to a few hundred megabytes of text.
const MAX_INFLATED: u64 = 16 * 1024 * 1024 * 1024;
const MAX_TIME: Duration = Duration::from_secs(60 * 60);
const BLOCK: usize = 128 * 1024;

struct Entry {
    name: String,
    method: u16,
    compressed: u64,
    size: u64,
    local: u64,
}

fn entries(file: &mut File, size: u64) -> Option<Vec<Entry>> {
    let (offset, length) = central_directory(file, size).ok()?;
    let directory = read_at(file, offset, length).ok()?;
    let mut out = Vec::new();
    let mut at = 0;
    while u32_at(&directory, at) == Some(CENTRAL) {
        let name_len = usize::from(u16_at(&directory, at + 28)?);
        let extra_len = usize::from(u16_at(&directory, at + 30)?);
        let comment_len = usize::from(u16_at(&directory, at + 32)?);
        let name = String::from_utf8_lossy(directory.get(at + 46..at + 46 + name_len)?);
        if !name.ends_with('/') {
            out.push(Entry {
                name: bounded(&name, 400),
                method: u16_at(&directory, at + 10)?,
                compressed: u64::from(u32_at(&directory, at + 20)?),
                size: u64::from(u32_at(&directory, at + 24)?),
                local: u64::from(u32_at(&directory, at + 42)?),
            });
        }
        at += 46 + name_len + extra_len + comment_len;
    }
    (!out.is_empty()).then_some(out)
}

/// What is left of the work allowed for one report.
struct Budget<'a> {
    inflated: u64,
    deadline: Instant,
    cancel: &'a AtomicBool,
}
impl Budget<'_> {
    fn spend(&mut self, bytes: usize) -> Option<()> {
        self.inflated = self.inflated.checked_sub(bytes as u64)?;
        (!self.cancel.load(Ordering::Relaxed) && Instant::now() < self.deadline).then_some(())
    }
}

/// Text of one entry handed on in blocks. `Ok(false)` for a file that is not
/// text, which is left after its first block; `None` when it cannot be read
/// to its end.
fn read_text(
    file: &mut File,
    entry: &Entry,
    budget: &mut Budget<'_>,
    addresses: &mut Addresses<'_>,
) -> Option<bool> {
    let header = read_at(file, entry.local, 30).ok()?;
    if u32_at(&header, 0)? != LOCAL {
        return None;
    }
    let skip = 30 + u64::from(u16_at(&header, 26)?) + u64::from(u16_at(&header, 28)?);
    file.seek(SeekFrom::Start(entry.local + skip)).ok()?;
    let mut source = file.take(entry.compressed);
    let mut first = true;
    let mut text = |block: &[u8]| -> bool {
        if std::mem::take(&mut first) && !is_text(block) {
            return false;
        }
        addresses.feed(block);
        true
    };
    let mut input = vec![0u8; BLOCK];
    let mut output = vec![0u8; BLOCK];
    let mut read = 0u64;
    match entry.method {
        0 => loop {
            let n = source.read(&mut input).ok()?;
            read += n as u64;
            if n == 0 {
                return (read == entry.compressed).then_some(true);
            }
            budget.spend(n)?;
            if !text(&input[..n]) {
                return Some(false);
            }
        },
        8 => {
            let mut state = InflateState::new_boxed(DataFormat::Raw);
            let (mut from, mut to, mut inflated) = (0, 0, 0u64);
            loop {
                if from == to {
                    (from, to) = (0, source.read(&mut input).ok()?);
                }
                let step = inflate(&mut state, &input[from..to], &mut output, MZFlush::None);
                from += step.bytes_consumed;
                inflated += step.bytes_written as u64;
                if step.bytes_written > 0 {
                    budget.spend(step.bytes_written)?;
                    if !text(&output[..step.bytes_written]) {
                        return Some(false);
                    }
                }
                match step.status {
                    Ok(MZStatus::StreamEnd) => return (inflated == entry.size).then_some(true),
                    Ok(_) | Err(MZError::Buf)
                        if step.bytes_consumed > 0 || step.bytes_written > 0 => {}
                    // Cut short or damaged.
                    _ => return None,
                }
            }
        }
        _ => None,
    }
}

const PLACE: &str = "bug report: ";
/// Whether another check already reported this address.
fn reported(rules: &VerifiedRules, report: &Report, kind: &Kind, value: &str) -> bool {
    let ids: Vec<&str> = match kind {
        Kind::Domain => rules
            .domain_matches(value)
            .iter()
            .map(|(rule, _)| rule.id.as_str())
            .collect(),
        _ => rules
            .matches(kind.clone(), value)
            .iter()
            .map(|rule| rule.id.as_str())
            .collect(),
    };
    report.findings.iter().any(|f| {
        ids.contains(&f.rule.as_str())
            && !f.evidence.starts_with(PLACE)
            && f.evidence.contains(value)
    })
}

pub fn analyze(path: &Path, rules: &VerifiedRules, report: &mut Report, cancel: &AtomicBool) {
    let archive = File::open(path).ok().and_then(|mut file| {
        let size = file.metadata().ok()?.len();
        let entries = entries(&mut file, size)?;
        Some((file, entries))
    });
    let Some((mut file, entries)) = archive else {
        report.check(
            "android_bugreport_addresses",
            "failed",
            "The bug report could not be opened to look for known spyware addresses.",
        );
        return;
    };
    let mut budget = Budget {
        inflated: MAX_INFLATED,
        deadline: Instant::now() + MAX_TIME,
        cancel,
    };
    let mut matches = Matches::new(rules);
    let (mut texts, mut unread) = (0usize, 0usize);
    for entry in &entries {
        if cancel.load(Ordering::Relaxed) {
            unread += 1;
            break;
        }
        let mut addresses = Addresses::new(rules);
        let outcome = read_text(&mut file, entry, &mut budget, &mut addresses);
        match outcome {
            Some(false) => continue,
            Some(true) => texts += 1,
            None => unread += 1,
        }
        // What was read of a damaged file still counts. An address already
        // reported from the phone's connections or settings is one finding.
        let mut found = addresses.finish();
        found
            .hits
            .retain(|(kind, value)| !reported(rules, report, kind, value));
        record_hits(
            &format!("{PLACE}{}", entry.name),
            found,
            report,
            &mut matches,
        );
    }
    let detail = format!(
        "{texts} text files of the bug report compared with known spyware domains and addresses."
    );
    if unread > 0 || matches.truncated {
        report.check(
            "android_bugreport_addresses",
            "skipped",
            &format!("{detail} {unread} files could not be read to the end."),
        );
    } else {
        report.check("android_bugreport_addresses", "completed", &detail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rules() -> VerifiedRules {
        let (bytes, key) = crate::rules::tests::fixture(1000);
        VerifiedRules::verify(&bytes, &key, 1000, 1).unwrap()
    }
    /// A ZIP archive with each file deflated, or stored when `stored`.
    fn zip(files: &[(&str, Vec<u8>, bool)]) -> Vec<u8> {
        let (mut out, mut directory) = (Vec::new(), Vec::new());
        for (name, data, stored) in files {
            let packed = if *stored {
                data.clone()
            } else {
                miniz_oxide::deflate::compress_to_vec(data, 6)
            };
            let method = if *stored { 0u16 } else { 8 };
            let local = out.len() as u32;
            let sizes = [
                &[0u8; 4][..],
                &(packed.len() as u32).to_le_bytes(),
                &(data.len() as u32).to_le_bytes(),
                &(name.len() as u16).to_le_bytes(),
                &[0, 0],
            ]
            .concat();
            out.extend(LOCAL.to_le_bytes());
            out.extend([20, 0, 0, 0]);
            out.extend(method.to_le_bytes());
            out.extend([0; 4]);
            out.extend(&sizes);
            out.extend(name.as_bytes());
            out.extend(&packed);
            directory.extend(CENTRAL.to_le_bytes());
            directory.extend([20, 0, 20, 0, 0, 0]);
            directory.extend(method.to_le_bytes());
            directory.extend([0; 4]);
            directory.extend(&sizes);
            directory.extend([0; 10]);
            directory.extend(local.to_le_bytes());
            directory.extend(name.as_bytes());
        }
        let offset = out.len() as u32;
        out.extend(&directory);
        out.extend([0x50, 0x4b, 5, 6, 0, 0, 0, 0]);
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((files.len() as u16).to_le_bytes());
        out.extend((directory.len() as u32).to_le_bytes());
        out.extend(offset.to_le_bytes());
        out.extend([0, 0]);
        out
    }
    fn analyzed(archive: &[u8]) -> Report {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bugreport.zip");
        std::fs::write(&path, archive).unwrap();
        let mut report = Report::new("android", 1);
        analyze(&path, &rules(), &mut report, &AtomicBool::new(false));
        report
    }
    #[test]
    fn a_known_server_deep_in_the_log_is_found_once() {
        let mut log = "12-22 03:14:15.926  1000  2000 I ActivityManager: ordinary line\n"
            .repeat(80_000)
            .into_bytes();
        log.extend(
            b"12-22 03:15:00.000 10231 10231 D OkHttp: --> POST https://api.indicator.invalid/up\n",
        );
        assert!(log.len() > 5_000_000);
        let report = analyzed(&zip(&[
            ("dumpstate.txt", log, false),
            (
                "FS/data/log.txt",
                b"api.indicator.invalid:443".to_vec(),
                true,
            ),
            ("proto/x.proto", b"\0\x01indicator.invalid".to_vec(), true),
        ]));
        assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
        assert!(report.findings[0]
            .evidence
            .starts_with("bug report: dumpstate.txt: api.indicator.invalid"));
        assert_eq!(report.checks[0].status, "completed");
        assert!(report.checks[0].detail.starts_with("2 text files"));
    }
    #[test]
    fn an_address_already_reported_is_not_repeated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bugreport.zip");
        std::fs::write(
            &path,
            zip(&[("log.txt", b"indicator.invalid:443".to_vec(), true)]),
        )
        .unwrap();
        let rules = rules();
        let mut report = Report::new("android", 1);
        Matches::new(&rules).inspect(
            &mut report,
            Kind::Domain,
            "indicator.invalid",
            "private DNS server",
            None,
        );
        analyze(&path, &rules, &mut report, &AtomicBool::new(false));
        assert_eq!(report.findings.len(), 1);
    }
    #[test]
    fn what_cannot_be_read_to_the_end_is_said() {
        let whole = zip(&[(
            "log.txt",
            b"line https://indicator.invalid/x\n".repeat(9000),
            false,
        )]);
        // Damaged in the middle of the deflated data.
        let mut damaged = whole.clone();
        for b in &mut damaged[90..110] {
            *b = 0xff;
        }
        let report = analyzed(&damaged);
        assert_eq!(report.checks[0].status, "skipped");
        assert!(report.checks[0].detail.contains("1 files could not"));
        assert_eq!(analyzed(b"not a zip").checks[0].status, "failed");
        assert_eq!(analyzed(&whole).checks[0].status, "completed");
    }
}
