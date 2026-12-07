//! Bounded reads of small protocol files written by confined helpers.
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    path::{Component, Path},
};

/// Read one regular file directly below the trusted workspace without
/// following a helper-created link, and never read more than `limit + 1`.
pub fn read_bounded(workspace: &Path, name: &str, limit: u64) -> io::Result<Vec<u8>> {
    let name = single_component(name)?;
    let file = open_no_follow(workspace, name)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid_data("control file is not a regular file"));
    }

    let mut bytes = Vec::new();
    file.take(
        limit
            .checked_add(1)
            .ok_or_else(|| invalid_data("control file limit is invalid"))?,
    )
    .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid_data("control file is too large"));
    }
    Ok(bytes)
}

fn single_component(name: &str) -> io::Result<&OsStr> {
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(name)), None) => Ok(name),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control file name must be one relative component",
        )),
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(unix)]
fn open_no_follow(workspace: &Path, name: &OsStr) -> io::Result<File> {
    use std::{
        ffi::CString,
        fs::OpenOptions,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{ffi::OsStrExt, fs::OpenOptionsExt},
        },
    };

    // The directory descriptor is the capability: openat resolves only the
    // validated child name beneath it. O_NOFOLLOW rejects the final link and
    // O_NONBLOCK prevents a FIFO from blocking before it can be type-checked.
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(workspace)?;
    let name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid control file name"))?;
    // SAFETY: directory and name remain alive for the call; a successful file
    // descriptor is immediately given one owning File.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new, owned descriptor and it has no other owner.
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

#[cfg(windows)]
fn open_no_follow(workspace: &Path, name: &OsStr) -> io::Result<File> {
    use std::{
        fs::OpenOptions,
        os::windows::fs::{MetadataExt, OpenOptionsExt},
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    // The private workspace is the trusted root and `name` is one component.
    // Opening the reparse point itself lets the handle metadata reject every
    // link or other reparse entry before any content is read.
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(workspace)?;
    let directory_metadata = directory.metadata()?;
    if !directory_metadata.is_dir()
        || directory_metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(invalid_data("control workspace is not a plain directory"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(workspace.join(name))?;
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid_data("control file is a reparse point"));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
compile_error!("secure control-file reads require a Unix or Windows target");
