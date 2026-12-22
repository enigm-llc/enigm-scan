//! Prepare authorized evidence before handing it to external parsers.
use cap_std::fs::Dir;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub struct Snapshot {
    pub files: u64,
    pub skipped: u64,
    /// A safety limit stopped the copy early. The copied subset is still
    /// analyzed, but coverage must be reported as partial.
    pub truncated: bool,
}
/// Safety bounds for copying user-selected evidence. Reaching them reduces
/// coverage instead of discarding the whole scan.
pub struct Limits {
    pub entries: usize,
    pub duration: Duration,
}
/// Sized for a full 2 TB phone (see the scan's limits).
pub const COPY_LIMITS: Limits = Limits {
    entries: 10_000_000,
    duration: Duration::from_secs(24 * 3600),
};
/// Safety bounds for metadata work over adapter-created evidence. Unlike a
/// copied snapshot, reaching any bound rejects and removes the private tree.
struct SanitizeLimits {
    entries: usize,
    depth: usize,
    duration: Duration,
}
const SANITIZE_LIMITS: SanitizeLimits = SanitizeLimits {
    entries: COPY_LIMITS.entries,
    depth: 40,
    duration: COPY_LIMITS.duration,
};
/// The destination must be a new directory in the agent's private workspace.
/// No symlinks, special files, arbitrary archive extraction or source writes.
pub fn snapshot(
    source: &Path,
    destination: &Path,
    cancel: &AtomicBool,
) -> Result<Snapshot, String> {
    snapshot_within(source, destination, cancel, &COPY_LIMITS)
}
pub fn snapshot_within(
    source: &Path,
    destination: &Path,
    cancel: &AtomicBool,
    limits: &Limits,
) -> Result<Snapshot, String> {
    let root = source.canonicalize().map_err(|_| "evidence_unavailable")?;
    if !root.is_dir() {
        return Err("evidence_not_directory".into());
    }
    let parent = destination
        .parent()
        .ok_or("workspace_failed")?
        .canonicalize()
        .map_err(|_| "workspace_failed")?;
    if parent.starts_with(&root) {
        return Err("evidence_workspace_overlap".into());
    }
    let input = Dir::open_ambient_dir(&root, cap_std::ambient_authority())
        .map_err(|_| "evidence_unavailable")?;
    fs::create_dir(destination).map_err(|_| "workspace_failed")?;
    let started = Instant::now();
    let mut result = Snapshot {
        files: 0,
        skipped: 0,
        truncated: false,
    };
    let reserve = (fs2::available_space(destination).map_err(|_| "workspace_failed")? / 20)
        .clamp(512 * 1024 * 1024, 2 * 1024 * 1024 * 1024);
    let mut chunk = [0u8; 65536];
    'entries: for (index, entry) in walkdir::WalkDir::new(&root)
        .follow_links(false)
        .max_depth(40)
        .into_iter()
        .enumerate()
    {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled".into());
        }
        if index >= limits.entries || started.elapsed() > limits.duration {
            result.truncated = true;
            break;
        }
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                result.skipped += 1;
                continue;
            }
        };
        if entry.file_type().is_dir() {
            if entry.depth() == 40 {
                result.skipped += 1;
            }
            continue;
        }
        if !entry.file_type().is_file() {
            result.skipped += 1;
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(&root)
            .map_err(|_| "evidence_path_invalid")?;
        let mut file = match input.open(relative) {
            Ok(f) => f,
            Err(_) => {
                result.skipped += 1;
                continue;
            }
        };
        let meta = file.metadata().map_err(|_| "evidence_unavailable")?;
        if !meta.is_file() {
            result.skipped += 1;
            continue;
        }
        let free = fs2::available_space(destination).map_err(|_| "workspace_failed")?;
        if meta.len() > free.saturating_sub(reserve) {
            return Err("insufficient_disk_space".into());
        }
        let target = destination.join(relative);
        fs::create_dir_all(target.parent().ok_or("evidence_path_invalid")?)
            .map_err(|_| "workspace_failed")?;
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|_| "workspace_failed")?;
        let mut size = 0u64;
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err("cancelled".into());
            }
            if started.elapsed() > limits.duration {
                // Never leave a partially copied file for parsers.
                drop(output);
                fs::remove_file(&target).map_err(|_| "workspace_failed")?;
                result.truncated = true;
                break 'entries;
            }
            let n = file.read(&mut chunk).map_err(|_| "evidence_unavailable")?;
            if n == 0 {
                break;
            }
            size += n as u64;
            if size % (64 * 1024 * 1024) < n as u64
                && fs2::available_space(destination).map_err(|_| "workspace_failed")? < reserve
            {
                return Err("insufficient_disk_space".into());
            }
            output
                .write_all(&chunk[..n])
                .map_err(|_| "workspace_failed")?;
        }
        result.files += 1;
    }
    Ok(result)
}
/// Evidence written by our own adapters into the private session workspace is
/// already isolated from user files, so it is not copied again (copying a large
/// device backup doubled disk use and hit copy limits). Device-controlled
/// content is still untrusted: remove anything that is not a regular file or
/// directory, so parsers never follow links or open special files.
pub fn sanitize_in_place(root: &Path, cancel: &AtomicBool) -> Result<Snapshot, String> {
    sanitize_within(root, cancel, &SANITIZE_LIMITS)
}
fn sanitize_within(
    root: &Path,
    cancel: &AtomicBool,
    limits: &SanitizeLimits,
) -> Result<Snapshot, String> {
    let meta = fs::symlink_metadata(root).map_err(|_| "evidence_unavailable")?;
    if !meta.is_dir() {
        return Err("evidence_not_directory".into());
    }
    let outcome = (|| -> Result<Option<Snapshot>, String> {
        let started = Instant::now();
        let mut entries = walkdir::WalkDir::new(root)
            .follow_links(false)
            .max_depth(limits.depth.saturating_add(1))
            .into_iter();
        let mut visited = 0usize;
        let mut result = Snapshot {
            files: 0,
            skipped: 0,
            truncated: false,
        };
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err("cancelled".into());
            }
            if visited >= limits.entries || started.elapsed() >= limits.duration {
                return Ok(None);
            }
            let Some(entry) = entries.next() else {
                return Ok(Some(result));
            };
            if started.elapsed() >= limits.duration {
                return Ok(None);
            }
            visited += 1;
            let entry = entry.map_err(|_| "evidence_unavailable")?;
            if entry.depth() > limits.depth {
                return Ok(None);
            }
            let kind = entry.file_type();
            if kind.is_dir() {
                continue;
            }
            if kind.is_file() {
                result.files += 1;
                continue;
            }
            fs::remove_file(entry.path()).map_err(|_| "evidence_sanitize_failed")?;
            result.skipped += 1;
        }
    })()?;
    if let Some(result) = outcome {
        return Ok(result);
    }
    // A bounded walk cannot prove that unvisited content is parser-safe.
    // Remove the whole private tree instead of analyzing a partial result.
    fs::remove_dir_all(root).map_err(|_| "evidence_sanitize_failed")?;
    Err("evidence_safety_limit".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creates_independent_snapshot_and_leaves_source_unchanged() {
        let input = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        fs::create_dir(input.path().join("nested")).unwrap();
        fs::write(input.path().join("nested/artifact"), b"synthetic evidence").unwrap();
        let target = work.path().join("snapshot");
        let result = snapshot(input.path(), &target, &AtomicBool::new(false)).unwrap();
        assert_eq!(result.files, 1);
        assert_eq!(result.skipped, 0);
        fs::write(target.join("nested/artifact"), b"parser changed copy").unwrap();
        assert_eq!(
            fs::read(input.path().join("nested/artifact")).unwrap(),
            b"synthetic evidence"
        );
    }
    #[cfg(unix)]
    #[test]
    fn excludes_external_links_and_honors_cancellation() {
        let input = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        fs::write(work.path().join("private"), b"not authorized").unwrap();
        std::os::unix::fs::symlink(work.path().join("private"), input.path().join("link")).unwrap();
        let target = work.path().join("snapshot");
        let result = snapshot(input.path(), &target, &AtomicBool::new(false)).unwrap();
        assert_eq!(result.skipped, 1);
        assert!(!target.join("link").exists());
        assert!(snapshot(
            input.path(),
            &work.path().join("cancelled"),
            &AtomicBool::new(true)
        )
        .is_err());
    }
    #[test]
    fn copy_limits_reduce_coverage_instead_of_failing() {
        let input = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        for n in 0..5 {
            fs::write(input.path().join(format!("artifact-{n}")), b"synthetic").unwrap();
        }
        let limits = Limits {
            entries: 3,
            duration: Duration::from_secs(60),
        };
        let target = work.path().join("snapshot");
        let result =
            snapshot_within(input.path(), &target, &AtomicBool::new(false), &limits).unwrap();
        assert!(result.truncated);
        assert_eq!(result.files, 2);
        assert_eq!(fs::read_dir(&target).unwrap().count(), 2);
        let full = snapshot(
            input.path(),
            &work.path().join("full"),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(!full.truncated);
        assert_eq!(full.files, 5);
    }
    #[cfg(unix)]
    #[test]
    fn sanitizes_acquired_evidence_without_copying_or_touching_link_targets() {
        let outside = tempfile::tempdir().unwrap();
        let acquired = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("private"), b"not authorized").unwrap();
        fs::create_dir(acquired.path().join("ab")).unwrap();
        fs::write(acquired.path().join("ab/abcdef"), b"synthetic backup file").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("private"),
            acquired.path().join("ab/link"),
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.path(), acquired.path().join("dir-link")).unwrap();
        let result = sanitize_in_place(acquired.path(), &AtomicBool::new(false)).unwrap();
        assert_eq!((result.files, result.skipped), (1, 2));
        assert!(fs::symlink_metadata(acquired.path().join("ab/link")).is_err());
        assert!(fs::symlink_metadata(acquired.path().join("dir-link")).is_err());
        assert_eq!(
            fs::read(outside.path().join("private")).unwrap(),
            b"not authorized"
        );
        assert!(sanitize_in_place(acquired.path(), &AtomicBool::new(true)).is_err());
    }
}
