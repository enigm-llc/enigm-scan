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

/// The entry of the archive's list of files at `at`, and where the next one
/// starts; `None` when it is not an entry or does not fit in the list.
fn entry_at(directory: &[u8], at: usize) -> Option<(Entry, usize)> {
    if u32_at(directory, at)? != CENTRAL {
        return None;
    }
    let name_end = at + 46 + usize::from(u16_at(directory, at + 28)?);
    let next = name_end
        + usize::from(u16_at(directory, at + 30)?)
        + usize::from(u16_at(directory, at + 32)?);
    let name = directory.get(at + 46..name_end)?;
    let entry = Entry {
        name: String::from_utf8_lossy(name).into_owned(),
        method: u16_at(directory, at + 10)?,
        compressed: u64::from(u32_at(directory, at + 20)?),
        size: u64::from(u32_at(directory, at + 24)?),
        local: u64::from(u32_at(directory, at + 42)?),
    };
    (next <= directory.len()).then_some((entry, next))
}
struct Listing {
    files: Vec<Entry>,
    /// Whether the list was read to its end and holds as many entries as the
    /// archive says. What comes after a damaged entry cannot be found.
    complete: bool,
}
fn listing(file: &mut File, size: u64) -> Option<Listing> {
    let directory = central_directory(file, size).ok()?;
    let bytes = read_at(file, directory.offset, directory.size).ok()?;
    let (mut files, mut listed, mut at) = (Vec::new(), 0usize, 0);
    while let Some((entry, next)) = entry_at(&bytes, at) {
        listed += 1;
        at = next;
        if !entry.name.ends_with('/') {
            files.push(entry);
        }
    }
    let said = usize::from(directory.entries);
    let complete = at == bytes.len() && listed.min(usize::from(u16::MAX)) == said;
    (!files.is_empty()).then_some(Listing { files, complete })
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

/// Whether a file's first block is text. Logs hold the odd raw byte some
/// program printed; binary files are full of them.
fn mostly_text(block: &[u8]) -> bool {
    let mut odd = 0;
    for chunk in block.utf8_chunks() {
        odd += chunk.invalid().len();
        odd += chunk
            .valid()
            .bytes()
            .filter(|b| b.is_ascii_control() && !b"\t\n\r\x1b".contains(b))
            .count();
    }
    is_text(block) || odd * 20 <= block.len()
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
        if std::mem::take(&mut first) && !mostly_text(block) {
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
        let listing = listing(&mut file, size)?;
        Some((file, listing))
    });
    let Some((mut file, listing)) = archive else {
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
    let (mut texts, mut others, mut unread) = (0usize, 0usize, 0usize);
    for entry in &listing.files {
        if cancel.load(Ordering::Relaxed) {
            unread += 1;
            break;
        }
        let mut addresses = Addresses::new(rules);
        let outcome = read_text(&mut file, entry, &mut budget, &mut addresses);
        match outcome {
            Some(false) => {
                others += 1;
                continue;
            }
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
            &format!("{PLACE}{}", bounded(&entry.name, 400)),
            found,
            report,
            &mut matches,
        );
    }
    // The report counts the files looked at, not the ones the archive claims.
    report.artifacts_analyzed = report.artifacts_analyzed.max((texts + others) as u64);
    let mut detail = format!(
        "{texts} text files of the bug report compared with known spyware domains and addresses."
    );
    let without_gaps = detail.len();
    if unread > 0 {
        detail.push_str(&format!(" {unread} files could not be read to the end."));
    }
    if !listing.complete {
        detail.push_str(
            " The report's list of files is damaged or cut short: any file after that point was not read.",
        );
    }
    if matches.truncated {
        detail.push_str(" There were too many matches: only part of them is included.");
    }
    report.check(
        "android_bugreport_addresses",
        if detail.len() == without_gaps {
            "completed"
        } else {
            "skipped"
        },
        &detail,
    );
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
    fn a_damaged_list_of_files_is_never_a_complete_check() {
        let archive = zip(&[
            ("first.txt", b"ordinary line\n".repeat(20), false),
            (
                "second.txt",
                b"https://indicator.invalid/x\n".to_vec(),
                false,
            ),
            ("third.txt", b"ordinary line\n".to_vec(), true),
        ]);
        let report = analyzed(&archive);
        assert_eq!(report.checks[0].status, "completed");
        assert_eq!(report.artifacts_analyzed, 3);
        assert_eq!(report.findings.len(), 1);
        let entries: Vec<usize> = (0..archive.len() - 4)
            .filter(|&at| u32_at(&archive, at) == Some(CENTRAL))
            .collect();
        let end = archive.len() - 22;
        // Files before the damage still count, and only those.
        let partial = |archive: &[u8], files: u64, what: &str| {
            let report = analyzed(archive);
            let check = &report.checks[0];
            assert_eq!(check.status, "skipped", "{what}");
            assert!(
                check
                    .detail
                    .contains("list of files is damaged or cut short"),
                "{what}: {}",
                check.detail
            );
            assert_eq!(report.artifacts_analyzed, files, "{what}");
            assert_eq!(report.findings.len(), 1, "{what}");
        };
        // The third entry is not an entry.
        let mut other = archive.clone();
        other[entries[2]] = b'X';
        partial(&other, 2, "unexpected header");
        // Its name, or its comment, goes past the end of the list.
        for field in [28, 32] {
            let mut long = archive.clone();
            long[entries[2] + field..entries[2] + field + 2].copy_from_slice(&900u16.to_le_bytes());
            partial(&long, 2, "entry longer than the list");
        }
        // The list ends in the middle of the third entry.
        let mut cut = archive.clone();
        let size = (end - entries[0] - 20) as u32;
        cut[end + 12..end + 16].copy_from_slice(&size.to_le_bytes());
        partial(&cut, 2, "list cut in an entry");
        // It ends between two entries: only the number of files tells.
        let size = (entries[2] - entries[0]) as u32;
        cut[end + 12..end + 16].copy_from_slice(&size.to_le_bytes());
        partial(&cut, 2, "list cut between entries");
        // The archive says it holds more files than it lists.
        let mut more = archive.clone();
        more[end + 10..end + 12].copy_from_slice(&5000u16.to_le_bytes());
        partial(&more, 3, "more files than listed");
    }
    #[test]
    fn a_log_with_raw_bytes_is_text() {
        let mut log = b"12-22 03:14:15.926  1000  2000 I adbd: ordinary line\n".repeat(20);
        log.extend(b"key \0\x01\xff\xfe\n https://indicator.invalid/x\n");
        assert!(!is_text(&log) && mostly_text(&log));
        let picture: Vec<u8> = (0..4000u32).map(|n| (n * 37 % 256) as u8).collect();
        assert!(!mostly_text(&picture));
        let report = analyzed(&zip(&[("log.txt", log, false), ("a.png", picture, true)]));
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.checks[0].status, "completed");
        assert!(report.checks[0].detail.starts_with("1 text files"));
        assert_eq!(report.artifacts_analyzed, 2);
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
