//! Files the app writes into a folder a confined helper can write to as well.
//! What the helper left there is not trusted: a link with the name of the
//! file would make the app write wherever it points, outside the scan.
use cap_std::fs::{Dir, OpenOptions};
use std::{
    io::{self, Write},
    path::Path,
};

/// Writes `bytes` to a new file `name` directly in `folder`, which the app
/// itself created. Whatever has that name is removed, never followed.
pub fn write(folder: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let folder = Dir::open_ambient_dir(folder, cap_std::ambient_authority())?;
    write_in(&folder, name, bytes)
}

/// The same in a folder already opened. A name that appears again between
/// the two steps is an error: the file is always created here.
pub(crate) fn write_in(folder: &Dir, name: &str, bytes: &[u8]) -> io::Result<()> {
    match folder.remove_file(name) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = folder.open_with(name, OpenOptions::new().write(true).create_new(true))?;
    file.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_replaced_whole_and_nothing_leaves_the_folder() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("scan");
        std::fs::create_dir(&folder).unwrap();
        write(&folder, "choice", b"a longer first text").unwrap();
        write(&folder, "choice", b"second").unwrap();
        assert_eq!(std::fs::read(folder.join("choice")).unwrap(), b"second");
        assert!(write(&folder, "../choice", b"x").is_err());
        assert!(!root.path().join("choice").exists());
        // A folder with that name is not emptied to make room.
        std::fs::create_dir(folder.join("taken")).unwrap();
        assert!(write(&folder, "taken", b"x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_with_the_name_of_the_file_is_removed_and_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("scan");
        std::fs::create_dir(&folder).unwrap();
        let kept = root.path().join("kept.txt");
        std::fs::write(&kept, "kept").unwrap();
        // To a file of the person, and to one that does not exist yet.
        for target in [kept.clone(), root.path().join("not-there")] {
            let link = folder.join("choice");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&target, &link).unwrap();
            write(&folder, "choice", b"stop").unwrap();
            assert!(std::fs::symlink_metadata(&link).unwrap().is_file());
            assert_eq!(std::fs::read(&link).unwrap(), b"stop");
        }
        assert_eq!(std::fs::read(&kept).unwrap(), b"kept");
        assert!(!root.path().join("not-there").exists());
    }
}
