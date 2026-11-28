//! Windows: MVT runs in an AppContainer with no capability, so it reaches no
//! network and no file of the person's, only the folders granted to it: the
//! engine's own (read and run) and the scan folder (everything). System files
//! stay readable, as for every AppContainer.
//!
//! The iPhone transport and adb stay outside: they need the USB driver and
//! Apple's mobile device service, which an AppContainer cannot reach.
use std::{
    collections::HashSet,
    ffi::OsStr,
    fs::File,
    os::windows::{
        ffi::OsStrExt,
        io::{FromRawHandle, RawHandle},
    },
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, LocalFree, SetHandleInformation, ERROR_SUCCESS, HANDLE, HANDLE_FLAG_INHERIT,
        WAIT_OBJECT_0,
    },
    Security::{
        Authorization::{
            GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
            GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID,
            TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
        },
        Isolation::{CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName},
        ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        SECURITY_CAPABILITIES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
    },
    Storage::FileSystem::{FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ},
    System::{
        Pipes::CreatePipe,
        Threading::{
            CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
            InitializeProcThreadAttributeList, ResumeThread, TerminateProcess,
            UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
            CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
            PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
        },
    },
};

const PROFILE: &str = "EnigmScan.Engines";

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}

/// The container's SID, created once for this account. Kept for the life of
/// the process (it is a few bytes).
struct Sid(PSID);
// SAFETY: the SID is immutable once created and only read.
unsafe impl Send for Sid {}
unsafe impl Sync for Sid {}

fn sid() -> Option<PSID> {
    static SID: OnceLock<Option<Sid>> = OnceLock::new();
    SID.get_or_init(|| {
        let name = wide(OsStr::new(PROFILE));
        let display = wide(OsStr::new("Enigm Scan engines"));
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call; the SID it returns is
        // owned here and never freed (it lives as long as the process).
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            let created = CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            );
            if created < 0 {
                // Already created by an earlier run: derive the same SID.
                sid = std::ptr::null_mut();
                if DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) < 0 {
                    return None;
                }
            }
        }
        Some(Sid(sid))
    })
    .as_ref()
    .map(|s| s.0)
}

pub fn available() -> bool {
    sid().is_some()
}

/// Whether granting `path` would open more than one folder of the app: a
/// drive's root, or a folder holding the person's profile or app data.
fn too_wide(path: &Path) -> bool {
    if path.parent().is_none() || path.components().count() <= 2 {
        return true;
    }
    [
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "PUBLIC",
        "PROGRAMDATA",
    ]
    .iter()
    .filter_map(std::env::var_os)
    .any(|home| Path::new(&home).starts_with(path))
}

/// Grants the container `access` to `path` and everything later created
/// beneath it. Done once per folder, and never for a folder that holds the
/// person's files.
fn grant(path: &Path, access: u32) -> bool {
    if too_wide(path) {
        return false;
    }
    static GRANTED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let granted = GRANTED.get_or_init(|| Mutex::new(HashSet::new()));
    if granted.lock().is_ok_and(|g| g.contains(path)) {
        return true;
    }
    let Some(sid) = sid() else {
        return false;
    };
    let name = wide(path.as_os_str());
    // SAFETY: the descriptor and both ACLs are owned here and freed with
    // LocalFree; the trustee points at the container SID, valid throughout.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ok = unsafe {
        let mut old: *mut ACL = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old,
            std::ptr::null_mut(),
            &mut descriptor,
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: access,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: sid as *mut u16,
            },
        };
        let mut new: *mut ACL = std::ptr::null_mut();
        let mut ok = SetEntriesInAclW(1, &entry, old, &mut new) == ERROR_SUCCESS;
        if ok {
            ok = SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new,
                std::ptr::null(),
            ) == ERROR_SUCCESS;
            LocalFree(new as _);
        }
        LocalFree(descriptor as _);
        ok
    };
    if ok {
        if let Ok(mut g) = granted.lock() {
            g.insert(path.to_path_buf());
        }
    }
    ok
}

/// Lets the container use a new scan folder before anything is written in
/// it, so every file the scan adds inherits the grant.
pub fn prepare_workspace(path: &Path) -> bool {
    available() && grant(path, FILE_ALL_ACCESS)
}

/// One argument quoted as the C runtime parses a command line.
fn quote(arg: &OsStr, line: &mut Vec<u16>) {
    let text: Vec<u16> = arg.encode_wide().collect();
    let plain = !text.is_empty()
        && !text
            .iter()
            .any(|&c| c == ' ' as u16 || c == '\t' as u16 || c == '"' as u16);
    if plain {
        line.extend(text);
        return;
    }
    line.push('"' as u16);
    let mut backslashes = 0;
    for &c in &text {
        if c == '\\' as u16 {
            backslashes += 1;
            continue;
        }
        if c == '"' as u16 {
            line.extend(std::iter::repeat_n('\\' as u16, backslashes * 2 + 1));
        } else {
            line.extend(std::iter::repeat_n('\\' as u16, backslashes));
        }
        backslashes = 0;
        line.push(c);
    }
    line.extend(std::iter::repeat_n('\\' as u16, backslashes * 2));
    line.push('"' as u16);
}

pub struct Contained {
    process: HANDLE,
}
// SAFETY: the process handle is owned and used from one thread at a time.
unsafe impl Send for Contained {}
impl Contained {
    pub fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        // SAFETY: the handle is ours and open until drop.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            if WaitForSingleObject(self.process, 0) != WAIT_OBJECT_0 {
                return Ok(None);
            }
            let mut code = 0u32;
            if GetExitCodeProcess(self.process, &mut code) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Some(code as i32))
        }
    }
    pub fn kill(&mut self) {
        // SAFETY: the handle is ours and open until drop.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            TerminateProcess(self.process, 1);
        }
    }
    pub fn wait(&mut self) -> std::io::Result<i32> {
        loop {
            if let Some(code) = self.try_wait()? {
                return Ok(code);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}
impl Drop for Contained {
    fn drop(&mut self) {
        // SAFETY: closed exactly once, here.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            CloseHandle(self.process);
        }
    }
}

/// The parent's ends of the three standard streams.
pub struct Pipes {
    pub stdin: File,
    pub stdout: File,
    pub stderr: File,
}

fn pipe() -> Option<(HANDLE, HANDLE)> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let (mut read, mut write): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: both out-pointers are valid; the handles are returned to the caller.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    (unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) } != 0).then_some((read, write))
}

/// Starts `program` in the container, suspended, hands its handle to
/// `attach` (the job that ends its tree), then lets it run.
pub fn spawn(
    program: &Path,
    args: &[String],
    workspace: &Path,
    environment: &[(String, std::ffi::OsString)],
    attach: impl FnOnce(HANDLE) -> Result<(), String>,
) -> Result<(Contained, Pipes), String> {
    let sid = sid().ok_or("engine_isolation_failed")?;
    let engine = program.parent().ok_or("engine_isolation_failed")?;
    if !grant(engine, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)
        || !grant(workspace, FILE_ALL_ACCESS)
    {
        return Err("engine_isolation_failed".into());
    }
    let mut line = Vec::new();
    quote(program.as_os_str(), &mut line);
    for arg in args {
        line.push(' ' as u16);
        quote(OsStr::new(arg), &mut line);
    }
    line.push(0);
    let mut variables: Vec<(String, std::ffi::OsString)> = environment.to_vec();
    // Windows points LOCALAPPDATA, TEMP and TMP of a container at its own
    // folder, and refuses to start it (error 203) when LOCALAPPDATA is not
    // there to replace. Engines keep their scratch files in the scan folder
    // through TMPDIR, which Python reads first.
    if !variables
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("LOCALAPPDATA"))
    {
        if let Some(value) = std::env::var_os("LOCALAPPDATA") {
            variables.push(("LOCALAPPDATA".into(), value));
        }
    }
    variables.sort_by_key(|(key, _)| key.to_uppercase());
    let mut block: Vec<u16> = Vec::new();
    for (key, value) in &variables {
        block.extend(OsStr::new(key).encode_wide());
        block.push('=' as u16);
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    let program_w = wide(program.as_os_str());
    let directory = wide(workspace.as_os_str());
    let (in_read, in_write) = pipe().ok_or("engine_pipe_failed")?;
    let (out_read, out_write) = pipe().ok_or("engine_pipe_failed")?;
    let (err_read, err_write) = pipe().ok_or("engine_pipe_failed")?;
    let close = |handles: &[HANDLE]| {
        for &h in handles {
            // SAFETY: each handle was created above and is closed once.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                CloseHandle(h);
            }
        }
    };
    // SAFETY: every pointer passed below stays valid until CreateProcessW
    // returns; handles created here are closed or handed to the caller.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        // Only the child's ends are inherited, and only by this child.
        for h in [in_write, out_read, err_read] {
            SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
        }
        let child_ends = [in_read, out_write, err_write];
        let mut size = 0usize;
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 2, 0, &mut size);
        let mut storage = vec![0u8; size];
        let list = storage.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        let capabilities = SECURITY_CAPABILITIES {
            AppContainerSid: sid,
            Capabilities: std::ptr::null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        };
        let ready = InitializeProcThreadAttributeList(list, 2, 0, &mut size) != 0
            && UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                &capabilities as *const _ as *const _,
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            ) != 0
            && UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                child_ends.as_ptr() as *const _,
                std::mem::size_of_val(&child_ends),
                std::ptr::null_mut(),
                std::ptr::null(),
            ) != 0;
        if !ready {
            close(&[in_read, in_write, out_read, out_write, err_read, err_write]);
            return Err("engine_isolation_failed".into());
        }
        let mut startup: STARTUPINFOEXW = std::mem::zeroed();
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = in_read;
        startup.StartupInfo.hStdOutput = out_write;
        startup.StartupInfo.hStdError = err_write;
        startup.lpAttributeList = list;
        let mut info: PROCESS_INFORMATION = std::mem::zeroed();
        let created = CreateProcessW(
            program_w.as_ptr(),
            line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_SUSPENDED
                | CREATE_NO_WINDOW,
            block.as_ptr() as *const _,
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        ) != 0;
        DeleteProcThreadAttributeList(list);
        close(&child_ends);
        if !created {
            #[cfg(test)]
            eprintln!("CreateProcessW: {}", std::io::Error::last_os_error());
            close(&[in_write, out_read, err_read]);
            return Err("engine_start_failed".into());
        }
        let contained = Contained {
            process: info.hProcess,
        };
        let pipes = Pipes {
            stdin: File::from_raw_handle(in_write as RawHandle),
            stdout: File::from_raw_handle(out_read as RawHandle),
            stderr: File::from_raw_handle(err_read as RawHandle),
        };
        if let Err(error) = attach(info.hProcess) {
            TerminateProcess(info.hProcess, 1);
            CloseHandle(info.hThread);
            return Err(error);
        }
        ResumeThread(info.hThread);
        CloseHandle(info.hThread);
        Ok((contained, pipes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// Inside the container (ENIGM_PROBE set), tries one thing and says how
    /// it went; run normally it does nothing.
    #[test]
    fn probe() {
        let Ok(action) = std::env::var("ENIGM_PROBE") else {
            return;
        };
        let (kind, target) = action.split_once(':').unwrap();
        let result = match kind {
            "read" => std::fs::read(target).map(|_| ()),
            "write" => std::fs::write(target, b"x"),
            "connect" => std::net::TcpStream::connect(target).map(|_| ()),
            _ => unreachable!(),
        };
        println!("probe:{}", if result.is_ok() { "ok" } else { "denied" });
    }

    fn contained(action: &str, workspace: &Path) -> String {
        let me = std::env::current_exe().unwrap();
        let mut environment: Vec<(String, std::ffi::OsString)> = ["SYSTEMROOT", "WINDIR"]
            .iter()
            .filter_map(|k| std::env::var_os(k).map(|v| (k.to_string(), v)))
            .collect();
        environment.push(("ENIGM_PROBE".into(), action.into()));
        environment.push(("TEMP".into(), workspace.into()));
        environment.push(("TMP".into(), workspace.into()));
        let (mut child, mut pipes) = spawn(
            &me,
            &[
                "--exact".into(),
                "windows_container::tests::probe".into(),
                "--nocapture".into(),
                "--test-threads=1".into(),
            ],
            workspace,
            &environment,
            |_| Ok(()),
        )
        .unwrap();
        drop(pipes.stdin);
        let mut out = String::new();
        pipes.stdout.read_to_string(&mut out).unwrap();
        child.wait().unwrap();
        out
    }

    #[test]
    fn never_grants_a_drive_or_a_folder_holding_the_profile() {
        let profile = std::env::var_os("USERPROFILE").unwrap();
        let profile = Path::new(&profile);
        assert!(too_wide(Path::new("C:\\")));
        assert!(too_wide(profile));
        assert!(too_wide(profile.parent().unwrap()));
        assert!(!too_wide(
            &profile.join("AppData\\Local\\Temp\\enigm-scan-x")
        ));
        assert!(!too_wide(Path::new("C:\\qa\\eng")));
    }

    #[test]
    fn mvt_in_its_container_reaches_only_the_scan_folder_and_no_network() {
        assert!(available(), "no AppContainer on this system");
        let workspace = tempfile::tempdir().unwrap();
        assert!(prepare_workspace(workspace.path()));
        let elsewhere = tempfile::tempdir().unwrap();
        let secret = elsewhere.path().join("secret.txt");
        std::fs::write(&secret, "private").unwrap();
        let own = workspace.path().join("result.txt");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let says = |action: String, expected: &str| {
            let out = contained(&action, workspace.path());
            assert!(
                out.contains(&format!("probe:{expected}")),
                "{action}: {out}"
            );
        };
        says(format!("write:{}", own.display()), "ok");
        says(format!("read:{}", own.display()), "ok");
        says(format!("read:{}", secret.display()), "denied");
        says(
            format!("write:{}", elsewhere.path().join("new.txt").display()),
            "denied",
        );
        says(format!("connect:{address}"), "denied");
        says("connect:1.1.1.1:443".into(), "denied");
    }

    fn line(args: &[&str]) -> String {
        let mut out = Vec::new();
        for (i, a) in args.iter().enumerate() {
            if i > 0 {
                out.push(' ' as u16);
            }
            quote(OsStr::new(a), &mut out);
        }
        String::from_utf16(&out).unwrap()
    }
    #[test]
    fn arguments_are_quoted_as_the_c_runtime_reads_them() {
        assert_eq!(line(&["a", "b c", ""]), r#"a "b c" """#);
        assert_eq!(line(&[r#"say "hi""#]), r#""say \"hi\"""#);
        assert_eq!(line(&[r"C:\Program Files\x\"]), r#""C:\Program Files\x\\""#);
        assert_eq!(line(&[r"C:\plain\path"]), r"C:\plain\path");
    }
}
