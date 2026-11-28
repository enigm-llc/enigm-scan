//! The programs that ran on an iPhone, read from the system log of its
//! sysdiagnose (`system_logs.logarchive`). On iOS 26 the shutdown log is
//! rewritten at every restart; the system log still keeps days of entries,
//! each naming the executable that wrote it and the library whose code wrote
//! it. Only the executable, the libraries from outside the system, how many
//! entries they wrote and when are kept: never the messages.
//!
//! Parsed with Mandiant's macos-unifiedlogs. The archive comes from the phone
//! and may be hostile: the walk is bounded in files, entries and time, and a
//! parser error ends the walk with what was read so far.
use macos_unifiedlogs::{
    cache::MemoryStringCache,
    filesystem::LogarchiveProvider,
    iterator::UnifiedLogIterator,
    parser::{build_log, collect_timesync},
    traits::{FileProvider, SourceFile},
    unified_log::UnifiedLogData,
};
use std::{
    collections::BTreeMap,
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// Longest the walk may take: a large archive is read in part, and says so.
pub const TIME_LIMIT: Duration = Duration::from_secs(8 * 60);
const MAX_TRACE_FILE: u64 = 256 * 1024 * 1024;
const MAX_FILES: usize = 4000;
const MAX_PROCESSES: usize = 20_000;
const MAX_LIBRARIES: usize = 5_000;

/// One executable seen in the system log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub path: String,
    /// RFC 3339, the first and last entries it wrote.
    pub first: String,
    pub last: String,
    pub entries: u64,
}
/// A library outside Apple's system volume whose code wrote to the system
/// log, with the first processes that loaded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    pub path: String,
    pub processes: Vec<String>,
    pub entries: u64,
    pub first: String,
    pub last: String,
}
/// Libraries on the system volume: Apple's, sealed, most of the entries.
fn system_library(path: &str) -> bool {
    path.starts_with("/System/") || path.starts_with("/usr/") || path == "/kernel"
}
#[derive(Debug, Default)]
pub struct Summary {
    pub processes: Vec<Process>,
    pub libraries: Vec<Library>,
    pub files: usize,
    pub entries: u64,
    /// False when a limit, a parser error or cancellation ended the walk.
    pub complete: bool,
}

/// The executables that wrote to the system log in `archive`.
pub fn processes(archive: &Path, cancel: &AtomicBool) -> Summary {
    let started = Instant::now();
    let provider = LogarchiveProvider::new(archive);
    let cache = MemoryStringCache::default();
    let mut summary = Summary {
        complete: true,
        ..Summary::default()
    };
    let Ok(timesync) = collect_timesync(&provider) else {
        summary.complete = false;
        return summary;
    };
    let mut seen: BTreeMap<String, Process> = BTreeMap::new();
    let mut libraries: BTreeMap<String, Library> = BTreeMap::new();
    let mut oversize = UnifiedLogData {
        header: Vec::new(),
        catalog_data: Vec::new(),
        oversize: Vec::new(),
        evidence: String::new(),
    };
    for mut file in provider.tracev3_files() {
        if cancel.load(Ordering::Relaxed)
            || started.elapsed() > TIME_LIMIT
            || summary.files >= MAX_FILES
        {
            summary.complete = false;
            break;
        }
        let mut data = Vec::new();
        if file
            .reader()
            .take(MAX_TRACE_FILE + 1)
            .read_to_end(&mut data)
            .is_err()
            || data.len() as u64 > MAX_TRACE_FILE
        {
            summary.complete = false;
            continue;
        }
        summary.files += 1;
        let chunks = UnifiedLogIterator {
            data,
            header: Vec::new(),
            evidence: file.source_path().to_string(),
        };
        // A malformed file must not end the scan: the parser runs isolated
        // and a panic only stops reading this archive.
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for mut chunk in chunks {
                if cancel.load(Ordering::Relaxed) || started.elapsed() > TIME_LIMIT {
                    return false;
                }
                chunk.oversize.append(&mut oversize.oversize);
                let (entries, _) = build_log(&chunk, &provider, &cache, &timesync, false);
                for entry in entries {
                    summary.entries += 1;
                    if entry.process.is_empty() || !entry.process.starts_with('/') {
                        continue;
                    }
                    if entry.library.starts_with('/')
                        && !system_library(&entry.library)
                        && (libraries.contains_key(&entry.library)
                            || libraries.len() < MAX_LIBRARIES)
                    {
                        let library =
                            libraries
                                .entry(entry.library.clone())
                                .or_insert_with(|| Library {
                                    path: crate::model::bounded(&entry.library, 1024),
                                    processes: Vec::new(),
                                    entries: 0,
                                    first: entry.timestamp.clone(),
                                    last: entry.timestamp.clone(),
                                });
                        library.entries += 1;
                        if library.processes.len() < 5
                            && !library.processes.contains(&entry.process)
                        {
                            library
                                .processes
                                .push(crate::model::bounded(&entry.process, 1024));
                        }
                        if entry.timestamp < library.first {
                            library.first = entry.timestamp.clone();
                        }
                        if entry.timestamp > library.last {
                            library.last = entry.timestamp.clone();
                        }
                    }
                    if !seen.contains_key(&entry.process) && seen.len() >= MAX_PROCESSES {
                        continue;
                    }
                    let process = seen
                        .entry(entry.process.clone())
                        .or_insert_with(|| Process {
                            path: crate::model::bounded(&entry.process, 1024),
                            first: entry.timestamp.clone(),
                            last: entry.timestamp.clone(),
                            entries: 0,
                        });
                    process.entries += 1;
                    if entry.timestamp < process.first {
                        process.first = entry.timestamp.clone();
                    }
                    if entry.timestamp > process.last {
                        process.last = entry.timestamp.clone();
                    }
                }
                oversize.oversize = chunk.oversize;
            }
            true
        }));
        if !matches!(read, Ok(true)) {
            summary.complete = false;
            break;
        }
    }
    summary.processes = seen.into_values().collect();
    summary.libraries = libraries.into_values().collect();
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_or_hostile_archive_yields_an_incomplete_summary_not_a_crash() {
        let cancel = AtomicBool::new(false);
        let empty = tempfile::tempdir().unwrap();
        let summary = processes(empty.path(), &cancel);
        assert!(summary.processes.is_empty());
        // Garbage named like the archive's files.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("Persist")).unwrap();
        std::fs::create_dir_all(dir.path().join("timesync")).unwrap();
        std::fs::write(
            dir.path().join("Persist/0000000000000001.tracev3"),
            b"\x00\x10garbage",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("timesync/0000000000000001.timesync"),
            b"junk",
        )
        .unwrap();
        let summary = processes(dir.path(), &cancel);
        assert!(summary.processes.is_empty());
    }
}
