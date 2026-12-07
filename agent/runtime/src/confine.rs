//! What each engine may reach while it reads data that came from a phone.
//!
//! A backup or a bug report may be built to exploit a parser. The engines
//! therefore run confined: they read their own files and the system's, write
//! only inside the scan's private folder, and reach no network beyond what
//! their job needs. On Linux this is Landlock (files, TCP ports, abstract
//! sockets and signals) and a seccomp filter on the socket calls Landlock
//! does not cover. Everything that allocates is prepared in the parent; the
//! child only makes three system calls between fork and exec. On macOS each
//! engine starts under Apple's sandbox with a profile written for it.

/// The access an engine gets.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub enum Policy {
    /// MVT: analysis and decryption. No network of any kind.
    Parser,
    /// The iPhone transport: Apple's USB multiplexer, a local socket. No TCP.
    Iphone,
    /// The private ADB server: USB devices and its own endpoint.
    AdbServer { endpoint: AdbEndpoint },
    /// An ADB command: only a connection to the session's server.
    AdbClient { endpoint: AdbEndpoint },
}

/// Where the session's private ADB server listens.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub enum AdbEndpoint {
    /// A socket file in a folder only this user can open (macOS, Linux).
    Socket(std::path::PathBuf),
    /// A loopback port, where ADB has no socket files (Windows) or the
    /// folder's path is too long for one.
    Port(u16),
}

/// Apple's sandbox launcher, which applies a profile and runs the engine.
pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// How far confinement reaches on this computer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Support {
    /// Files outside the engine, the system and the scan folder are out of reach.
    pub files: bool,
    /// Network access is limited to what each engine needs.
    pub network: bool,
}

/// The report's account of how the engines ran: (status, detail).
pub fn check() -> (&'static str, &'static str) {
    #[cfg(windows)]
    if support().files {
        return ("completed", "MVT, which reads the phone's data, ran isolated: only its own files, the system's and this scan's private folder, and no network. The programs that copy the phone over USB ran with your account's permissions: an isolated program cannot reach the USB driver or Apple's device service.");
    }
    match support() {
        Support { files: true, network: true } => ("completed", "The engines that read the phone's data ran confined: only their own files, the system's and this scan's private folder, and no network beyond what each needs."),
        Support { files: true, network: false } => ("completed", "The engines that read the phone's data ran confined to their own files, the system's and this scan's private folder; this system cannot limit their network access."),
        _ => ("skipped", "This system offers no way to confine the engines that read the phone's data: they ran with your account's permissions, limited only in time, file size and environment."),
    }
}

#[cfg(target_os = "linux")]
pub use linux::{support, Prepared};
#[cfg(target_os = "macos")]
pub use macos::{profile, support};

#[cfg(windows)]
pub fn support() -> Support {
    let available = crate::windows_container::available();
    Support {
        files: available,
        network: available,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn support() -> Support {
    Support::default()
}

/// Readies a new scan folder for confined engines, before anything is
/// written in it (Windows grants its container access once, inherited by
/// every file the scan adds).
pub fn prepare_workspace(path: &std::path::Path) {
    #[cfg(windows)]
    crate::windows_container::prepare_workspace(path);
    #[cfg(not(windows))]
    let _ = path;
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{sandbox_profile, AdbEndpoint, Policy, Support, SANDBOX_EXEC};
    use std::path::Path;

    pub fn support() -> Support {
        let available = Path::new(SANDBOX_EXEC).is_file();
        Support {
            files: available,
            network: available,
        }
    }

    /// The sandbox profile of an engine, or None where it cannot be written
    /// (a path that is not text, a folder that does not exist).
    pub fn profile(policy: &Policy, engine: &Path, workspace: &Path) -> Option<String> {
        if !support().files {
            return None;
        }
        // The sandbox matches resolved paths: /var is /private/var.
        let engine = std::fs::canonicalize(engine).ok()?;
        let work = std::fs::canonicalize(workspace).ok()?;
        let mut policy = policy.clone();
        if let Policy::AdbServer {
            endpoint: AdbEndpoint::Socket(socket),
        }
        | Policy::AdbClient {
            endpoint: AdbEndpoint::Socket(socket),
        } = &mut policy
        {
            let name = socket.file_name()?.to_owned();
            *socket = std::fs::canonicalize(socket.parent()?).ok()?.join(name);
        }
        Some(sandbox_profile(&policy, engine.to_str()?, work.to_str()?))
    }
}

/// A quoted string for Apple's sandbox profile language.
#[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The macOS sandbox profile for `policy`, given resolved paths. Written in
/// plain Rust so that it is built and tested on every platform.
#[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
fn sandbox_profile(policy: &Policy, engine: &str, work: &str) -> String {
    let (engine, work) = (quoted(engine), quoted(work));
    let mut rules = format!(
        r#"(version 1)
(deny default)
(import "system.sb")
(allow process-fork)
;; System programs an engine may start inherit this same sandbox.
(allow process-exec
  (subpath {engine})
  (subpath "/bin")
  (subpath "/usr/bin")
  (subpath "/usr/sbin")
  (subpath "/usr/libexec"))
(allow signal (target same-sandbox))
(allow process-info* (target same-sandbox))
(allow sysctl-read)
(allow file-read-metadata)
(allow file-read*
  (subpath {engine})
  (subpath {work})
  (subpath "/System")
  (subpath "/usr/lib")
  (subpath "/usr/share")
  (subpath "/Library/Apple/System")
  (subpath "/private/etc")
  (subpath "/private/var/db/timezone")
  (subpath "/bin")
  (subpath "/usr/bin")
  (subpath "/usr/sbin")
  (subpath "/usr/libexec")
  (literal "/dev/null")
  (literal "/dev/random")
  (literal "/dev/urandom")
  (literal "/dev/dtracehelper"))
(allow file-write* (subpath {work}))
(allow file-write-data (literal "/dev/null") (literal "/dev/dtracehelper"))
(allow file-ioctl (literal "/dev/dtracehelper"))
"#
    );
    match policy {
        Policy::Parser => {}
        Policy::Iphone => {
            rules.push_str(
                r#"(allow network-outbound (remote unix-socket (path-literal "/private/var/run/usbmuxd")))
(allow iokit-get-properties)
"#,
            );
        }
        Policy::AdbServer {
            endpoint: AdbEndpoint::Socket(socket),
        } => {
            // The session only uses a socket whose path is plain text.
            let adb_socket = quoted(&socket.to_string_lossy());
            rules.push_str(&format!(
                r#"(allow network-bind (local unix-socket (path-literal {adb_socket})))
(allow network-inbound (local unix-socket (path-literal {adb_socket})))
(allow network-outbound (remote unix-socket (path-literal {adb_socket})))
(allow iokit-open)
(allow iokit-get-properties)
(allow iokit-set-properties)
"#
            ));
        }
        Policy::AdbServer {
            endpoint: AdbEndpoint::Port(port),
        } => {
            rules.push_str(&format!(
                r#"(allow network-bind (local ip "localhost:{port}"))
(allow network-inbound (local ip "localhost:{port}"))
(allow network-outbound (remote ip "localhost:{port}"))
(allow iokit-open)
(allow iokit-get-properties)
(allow iokit-set-properties)
"#
            ));
        }
        Policy::AdbClient {
            endpoint: AdbEndpoint::Socket(socket),
        } => {
            // The session only uses a socket whose path is plain text.
            let adb_socket = quoted(&socket.to_string_lossy());
            rules.push_str(&format!(
                "(allow network-outbound (remote unix-socket (path-literal {adb_socket})))\n"
            ));
        }
        Policy::AdbClient {
            endpoint: AdbEndpoint::Port(port),
        } => {
            rules.push_str(&format!(
                "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
            ));
        }
    }
    rules
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{AdbEndpoint, Policy, Support};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::OnceLock;

    // Landlock (include/uapi/linux/landlock.h); the same numbers on every
    // architecture.
    const SYS_CREATE_RULESET: libc::c_long = 444;
    const SYS_ADD_RULE: libc::c_long = 445;
    const SYS_RESTRICT_SELF: libc::c_long = 446;
    const CREATE_RULESET_VERSION: u32 = 1;
    const RULE_PATH_BENEATH: u32 = 1;
    const RULE_NET_PORT: u32 = 2;

    const EXECUTE: u64 = 1 << 0;
    const WRITE_FILE: u64 = 1 << 1;
    const READ_FILE: u64 = 1 << 2;
    const READ_DIR: u64 = 1 << 3;
    const REMOVE_DIR: u64 = 1 << 4;
    const REMOVE_FILE: u64 = 1 << 5;
    const MAKE_CHAR: u64 = 1 << 6;
    const MAKE_DIR: u64 = 1 << 7;
    const MAKE_REG: u64 = 1 << 8;
    const MAKE_SOCK: u64 = 1 << 9;
    const MAKE_FIFO: u64 = 1 << 10;
    const MAKE_BLOCK: u64 = 1 << 11;
    const MAKE_SYM: u64 = 1 << 12;
    const REFER: u64 = 1 << 13;
    const TRUNCATE: u64 = 1 << 14;
    const IOCTL_DEV: u64 = 1 << 15;
    /// Rights that apply to a file rather than a directory.
    const FILE_RIGHTS: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;
    const READ: u64 = READ_FILE | READ_DIR;
    const BIND_TCP: u64 = 1 << 0;
    const CONNECT_TCP: u64 = 1 << 1;
    const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const SCOPE_SIGNAL: u64 = 1 << 1;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }
    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }
    #[repr(C)]
    struct NetPortAttr {
        allowed_access: u64,
        port: u64,
    }
    /// The Landlock version this kernel speaks, 0 when it has none.
    fn abi() -> i64 {
        static ABI: OnceLock<i64> = OnceLock::new();
        *ABI.get_or_init(|| {
            // SAFETY: the version query takes no pointer.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let abi = unsafe {
                libc::syscall(
                    SYS_CREATE_RULESET,
                    std::ptr::null::<RulesetAttr>(),
                    0usize,
                    CREATE_RULESET_VERSION,
                )
            };
            abi.max(0)
        })
    }
    fn seccomp() -> bool {
        static SECCOMP: OnceLock<bool> = OnceLock::new();
        // SAFETY: PR_GET_SECCOMP reads this thread's mode; it fails only where
        // the kernel was built without seccomp.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        *SECCOMP.get_or_init(|| unsafe { libc::prctl(libc::PR_GET_SECCOMP) } >= 0)
    }
    pub fn support() -> Support {
        Support {
            files: abi() >= 1,
            // TCP ports need Landlock 4; the other families, seccomp.
            network: abi() >= 4 && seccomp(),
        }
    }

    fn handled_fs(abi: i64) -> u64 {
        let mut rights = EXECUTE
            | WRITE_FILE
            | READ_FILE
            | READ_DIR
            | REMOVE_DIR
            | REMOVE_FILE
            | MAKE_CHAR
            | MAKE_DIR
            | MAKE_REG
            | MAKE_SOCK
            | MAKE_FIFO
            | MAKE_BLOCK
            | MAKE_SYM;
        if abi >= 2 {
            rights |= REFER;
        }
        if abi >= 3 {
            rights |= TRUNCATE;
        }
        if abi >= 5 {
            rights |= IOCTL_DEV;
        }
        rights
    }

    /// A policy made ready to apply in the child.
    pub struct Prepared {
        ruleset: Option<OwnedFd>,
        filter: Vec<libc::sock_filter>,
    }
    impl Prepared {
        pub fn new(policy: &Policy, engine: &Path, workspace: &Path) -> Self {
            Self {
                ruleset: ruleset(policy, engine, workspace),
                filter: if seccomp() {
                    socket_filter(policy)
                } else {
                    Vec::new()
                },
            }
        }
        /// Applies the policy to the calling process, for good.
        ///
        /// # Safety
        /// Called between fork and exec: makes only system calls, allocates
        /// nothing and touches no lock.
        pub unsafe fn apply(&self) -> std::io::Result<()> {
            if self.ruleset.is_none() && self.filter.is_empty() {
                return Ok(());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(ruleset) = &self.ruleset {
                // Resolve this after fork so /proc/self names the confined
                // child, not the application that prepared the ruleset.
                add_proc_self(ruleset);
                if libc::syscall(SYS_RESTRICT_SELF, ruleset.as_raw_fd(), 0u32) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if !self.filter.is_empty() {
                let program = libc::sock_fprog {
                    len: self.filter.len() as u16,
                    filter: self.filter.as_ptr() as *mut libc::sock_filter,
                };
                if libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &program as *const libc::sock_fprog,
                ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        }
    }

    fn ruleset(policy: &Policy, engine: &Path, workspace: &Path) -> Option<OwnedFd> {
        let abi = abi();
        if abi < 1 {
            return None;
        }
        let fs = handled_fs(abi);
        let net = if abi >= 4 { BIND_TCP | CONNECT_TCP } else { 0 };
        let scoped = if abi >= 6 {
            SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
        } else {
            0
        };
        let attr = RulesetAttr {
            handled_access_fs: fs,
            handled_access_net: net,
            scoped,
        };
        // SAFETY: attr outlives the call and its size is passed with it.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let fd = unsafe {
            libc::syscall(
                SYS_CREATE_RULESET,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: the kernel returned a new descriptor that nothing else owns.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let system = READ | EXECUTE;
        let mut paths: Vec<(&Path, u64)> = vec![
            // The engine's own files: a PyInstaller folder or one binary.
            (engine, system),
            (workspace, fs),
            (Path::new("/usr"), system),
            (Path::new("/lib"), system),
            (Path::new("/lib64"), system),
            (Path::new("/lib32"), system),
            (Path::new("/bin"), system),
            (Path::new("/sbin"), system),
            (Path::new("/etc"), READ),
            (Path::new("/sys"), READ),
            // The kernel's version, read by the iPhone transport when it
            // loads (to tell WSL apart); nothing about other processes.
            (Path::new("/proc/version"), READ_FILE),
            (Path::new("/dev/null"), READ_FILE | WRITE_FILE),
            (Path::new("/dev/zero"), READ_FILE),
            (Path::new("/dev/random"), READ_FILE),
            (Path::new("/dev/urandom"), READ_FILE),
        ];
        if matches!(policy, Policy::AdbServer { .. }) {
            // USB devices are opened and driven through ioctl.
            paths.push((Path::new("/dev/bus/usb"), READ | WRITE_FILE | IOCTL_DEV));
            paths.push((Path::new("/run/udev"), READ));
        }
        for (path, access) in paths {
            add_path(&ruleset, path, access & fs);
        }
        if net != 0 {
            // A server on a loopback port: only that port, as before.
            let ports: &[(u16, u64)] = match policy {
                Policy::AdbServer {
                    endpoint: AdbEndpoint::Port(port),
                } => &[(*port, BIND_TCP | CONNECT_TCP)],
                Policy::AdbClient {
                    endpoint: AdbEndpoint::Port(port),
                } => &[(*port, CONNECT_TCP)],
                _ => &[],
            };
            for &(port, access) in ports {
                let rule = NetPortAttr {
                    allowed_access: access,
                    port: port as u64,
                };
                // SAFETY: rule outlives the call; the descriptor is ours.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                let added = unsafe {
                    libc::syscall(
                        SYS_ADD_RULE,
                        ruleset.as_raw_fd(),
                        RULE_NET_PORT,
                        &rule as *const NetPortAttr,
                        0u32,
                    )
                };
                if added != 0 {
                    return None;
                }
            }
        }
        Some(ruleset)
    }

    /// Grants read access to only the confined process's procfs directory.
    /// This must run in the child because `/proc/self` resolves per process.
    unsafe fn add_proc_self(ruleset: &OwnedFd) {
        const PROC_SELF: &[u8] = b"/proc/self\0";
        // SAFETY: PROC_SELF is a static, nul-terminated path.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let fd = libc::open(
            PROC_SELF.as_ptr().cast(),
            libc::O_PATH | libc::O_CLOEXEC | libc::O_DIRECTORY,
        );
        if fd < 0 {
            // procfs is optional; without this rule it remains inaccessible.
            return;
        }
        // SAFETY: open returned a new descriptor that nothing else owns.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let parent = OwnedFd::from_raw_fd(fd);
        let rule = PathBeneathAttr {
            allowed_access: READ,
            parent_fd: parent.as_raw_fd(),
        };
        // A failed compatibility grant leaves procfs denied by the ruleset.
        // SAFETY: rule outlives the call; both descriptors are ours.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        libc::syscall(
            SYS_ADD_RULE,
            ruleset.as_raw_fd(),
            RULE_PATH_BENEATH,
            &rule as *const PathBeneathAttr,
            0u32,
        );
    }

    /// Grants `access` beneath `path`; a path that does not exist is skipped.
    fn add_path(ruleset: &OwnedFd, path: &Path, access: u64) {
        let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        // SAFETY: name is a valid C string; O_PATH opens nothing for reading.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let fd = unsafe { libc::open(name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return;
        }
        // SAFETY: open returned a new descriptor that nothing else owns.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let parent = unsafe { OwnedFd::from_raw_fd(fd) };
        let access = if path.is_dir() {
            access
        } else {
            access & FILE_RIGHTS
        };
        let rule = PathBeneathAttr {
            allowed_access: access,
            parent_fd: parent.as_raw_fd(),
        };
        // SAFETY: rule outlives the call; both descriptors are ours.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::syscall(
                SYS_ADD_RULE,
                ruleset.as_raw_fd(),
                RULE_PATH_BENEATH,
                &rule as *const PathBeneathAttr,
                0u32,
            );
        }
    }

    // seccomp: which sockets an engine may open. Landlock already limits TCP
    // to the allowed ports; this closes UDP, raw and netlink sockets, and,
    // for MVT, connecting anywhere at all (a local socket such as the
    // desktop's message bus included). The iPhone engine receives usbmuxd
    // from a broker instead. io_uring could do the same calls without these
    // checks, so it is refused too.
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
    const RET_ALLOW: u32 = 0x7fff_0000;
    const RET_KILL: u32 = 0x8000_0000; // SECCOMP_RET_KILL_PROCESS
    const RET_EACCES: u32 = 0x0005_0000 | libc::EACCES as u32;
    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG0: u32 = 16;
    const OFF_ARG1: u32 = 24;
    const OFF_ARG4: u32 = 48;
    const OFF_ARG4_HI: u32 = 52;

    fn stmt(code: u32, k: u32) -> libc::sock_filter {
        libc::sock_filter {
            code: code as u16,
            jt: 0,
            jf: 0,
            k,
        }
    }
    fn jump(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        }
    }
    const LD_W_ABS: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    const JEQ_K: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
    const JGE_K: u32 = libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K;
    const AND_K: u32 = libc::BPF_ALU | libc::BPF_AND | libc::BPF_K;
    const RET_K: u32 = libc::BPF_RET | libc::BPF_K;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn socket_filter(policy: &Policy) -> Vec<libc::sock_filter> {
        let (inet, netlink, connect) = match policy {
            Policy::Parser => (false, false, false),
            // Linux iPhone engines receive preconnected usbmuxd descriptors
            // from the runtime; destination-blind connect is never needed.
            Policy::Iphone => (false, false, false),
            Policy::AdbServer {
                endpoint: AdbEndpoint::Socket(_),
            } => (false, true, true),
            Policy::AdbClient {
                endpoint: AdbEndpoint::Socket(_),
            } => (false, false, true),
            // A loopback port needs IP sockets, limited by Landlock to it.
            Policy::AdbServer {
                endpoint: AdbEndpoint::Port(_),
            } => (true, true, true),
            Policy::AdbClient {
                endpoint: AdbEndpoint::Port(_),
            } => (true, false, true),
        };
        let restricted_unix = matches!(policy, Policy::Parser | Policy::Iphone);
        let verdict = |allowed: bool| stmt(RET_K, if allowed { RET_ALLOW } else { RET_EACCES });
        let mut f = vec![
            stmt(LD_W_ABS, OFF_ARCH),
            jump(JEQ_K, ARCH, 1, 0),
            stmt(RET_K, RET_KILL),
            stmt(LD_W_ABS, OFF_NR),
        ];
        // x32 system calls on x86_64 would bypass the numbers below.
        #[cfg(target_arch = "x86_64")]
        f.extend([jump(JGE_K, 0x4000_0000, 0, 1), stmt(RET_K, RET_EACCES)]);
        f.extend([
            jump(JEQ_K, libc::SYS_io_uring_setup as u32, 0, 1),
            stmt(RET_K, RET_EACCES),
            jump(JEQ_K, libc::SYS_connect as u32, 0, 1),
            verdict(connect),
        ]);
        if restricted_unix {
            f.extend([
                // Confined engines must use existing channels only.
                // Keep endpoint creation in the parent runtime.
                jump(JEQ_K, libc::SYS_bind as u32, 0, 1),
                stmt(RET_K, RET_EACCES),
                jump(JEQ_K, libc::SYS_sendmsg as u32, 0, 1),
                stmt(RET_K, RET_EACCES),
                jump(JEQ_K, libc::SYS_sendmmsg as u32, 0, 1),
                stmt(RET_K, RET_EACCES),
                // send()/sendall() use sendto with a null destination on a
                // connected usbmuxd descriptor. Addressed sends have a
                // non-null arg4 and are denied for every pathname/encoding.
                jump(JEQ_K, libc::SYS_sendto as u32, 0, 7),
                stmt(LD_W_ABS, OFF_ARG4),
                jump(JEQ_K, 0, 1, 0),
                stmt(RET_K, RET_EACCES),
                stmt(LD_W_ABS, OFF_ARG4_HI),
                jump(JEQ_K, 0, 0, 1),
                stmt(RET_K, RET_ALLOW),
                stmt(RET_K, RET_EACCES),
            ]);
        }
        f.extend([
            jump(JEQ_K, libc::SYS_socket as u32, 1, 0),
            stmt(RET_K, RET_ALLOW),
            // socket(domain, type, protocol)
            stmt(LD_W_ABS, OFF_ARG0),
            jump(JEQ_K, libc::AF_UNIX as u32, 0, 1),
            stmt(RET_K, RET_ALLOW),
            jump(JEQ_K, libc::AF_NETLINK as u32, 0, 1),
            verdict(netlink),
            jump(JEQ_K, libc::AF_INET as u32, 1, 0),
            jump(JEQ_K, libc::AF_INET6 as u32, 0, 4),
            // Internet sockets: stream (TCP) only, and only where allowed.
            stmt(LD_W_ABS, OFF_ARG1),
            stmt(AND_K, 0xf),
            jump(JEQ_K, libc::SOCK_STREAM as u32, 0, 1),
            verdict(inet),
            stmt(RET_K, RET_EACCES),
        ]);
        f
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    fn socket_filter(_policy: &Policy) -> Vec<libc::sock_filter> {
        Vec::new()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::process::{run, Output};
    use std::{path::Path, sync::atomic::AtomicBool, time::Duration};

    fn python(policy: &Policy, work: &Path, code: &str) -> Output {
        run(
            Path::new("/usr/bin/python3"),
            &["-I".into(), "-c".into(), code.into()],
            work,
            &AtomicBool::new(false),
            Duration::from_secs(20),
            policy.clone(),
        )
        .unwrap()
    }
    fn says(out: &Output, text: &str) -> bool {
        String::from_utf8_lossy(&out.stdout).contains(text)
    }
    /// Prints "ok" when `attempt` succeeds and "denied" when it raises.
    fn attempt(attempt: &str) -> String {
        format!("try:\n {attempt}\n print('ok')\nexcept OSError as e:\n print('denied', e.errno)")
    }

    #[test]
    fn engines_reach_only_the_scan_folder_and_the_system() {
        if !support().files || !Path::new("/usr/bin/python3").exists() {
            return;
        }
        let work = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let secret = elsewhere.path().join("secret.txt");
        std::fs::write(&secret, "private").unwrap();
        for policy in [
            Policy::Parser,
            Policy::Iphone,
            Policy::AdbClient {
                endpoint: AdbEndpoint::Port(5037),
            },
            Policy::AdbClient {
                endpoint: AdbEndpoint::Socket(work.path().join("adb.sock")),
            },
        ] {
            let read = python(
                &policy,
                work.path(),
                &attempt(&format!("open({:?}).read()", secret.to_str().unwrap())),
            );
            assert!(says(&read, "denied"), "{policy:?} read a file outside");
            let write = python(
                &policy,
                work.path(),
                &attempt(&format!(
                    "open({:?}, 'w').write('x')",
                    elsewhere.path().join("new").to_str().unwrap()
                )),
            );
            assert!(says(&write, "denied"), "{policy:?} wrote outside");
            let own = python(
                &policy,
                work.path(),
                &attempt("open('result.txt', 'w').write('x'); open('/etc/hostname').read()"),
            );
            assert!(says(&own, "ok"), "{policy:?} could not use its folder");
        }
    }

    #[test]
    fn engines_reach_only_the_network_they_need() {
        if !support().network || !Path::new("/usr/bin/python3").exists() {
            return;
        }
        let work = tempfile::tempdir().unwrap();
        let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (port, other_port) = (
            allowed.local_addr().unwrap().port(),
            other.local_addr().unwrap().port(),
        );
        let tcp = |p: u16| {
            attempt(&format!(
                "import socket; socket.create_connection(('127.0.0.1', {p}), 2)"
            ))
        };
        let udp = attempt("import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM)");
        let unix_dir = tempfile::tempdir().unwrap();
        let unix_path = unix_dir.path().join("bus");
        let _bus = std::os::unix::net::UnixListener::bind(&unix_path).unwrap();
        let unix = attempt(&format!(
            "import socket; s = socket.socket(socket.AF_UNIX); s.connect({:?})",
            unix_path.to_str().unwrap()
        ));
        // MVT: nothing at all, a local socket such as the desktop bus included.
        for code in [tcp(port), udp.clone(), unix.clone()] {
            assert!(says(&python(&Policy::Parser, work.path(), &code), "denied"));
        }
        // The iPhone transport: no TCP, and on Linux no connection of its
        // own either; the runtime hands it connected usbmuxd sockets.
        assert!(says(
            &python(&Policy::Iphone, work.path(), &tcp(port)),
            "denied"
        ));
        assert!(says(&python(&Policy::Iphone, work.path(), &unix), "denied"));
        // ADB on a loopback port: its own port only, over TCP only.
        let client = Policy::AdbClient {
            endpoint: AdbEndpoint::Port(port),
        };
        assert!(says(&python(&client, work.path(), &tcp(port)), "ok"));
        assert!(says(
            &python(&client, work.path(), &tcp(other_port)),
            "denied"
        ));
        assert!(says(&python(&client, work.path(), &udp), "denied"));
        // ADB on a socket file: that socket, and no TCP at all.
        let socket_client = Policy::AdbClient {
            endpoint: AdbEndpoint::Socket(unix_path.clone()),
        };
        assert!(says(&python(&socket_client, work.path(), &unix), "ok"));
        assert!(says(
            &python(&socket_client, work.path(), &tcp(port)),
            "denied"
        ));
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    fn balanced(text: &str) -> bool {
        let mut depth = 0i32;
        let mut in_string = false;
        let mut escaped = false;
        for c in text.chars() {
            match (in_string, escaped, c) {
                (true, true, _) => escaped = false,
                (true, false, '\\') => escaped = true,
                (true, false, '"') => in_string = false,
                (false, _, '"') => in_string = true,
                (false, _, '(') => depth += 1,
                (false, _, ')') => depth -= 1,
                _ => {}
            }
            if depth < 0 {
                return false;
            }
        }
        depth == 0 && !in_string
    }

    #[test]
    fn each_macos_engine_gets_only_its_own_network() {
        let engine = "/Applications/Enigm Scan.app/Contents/Resources/engines/mvt-engine";
        let work = "/private/var/folders/x/T/enigm-scan-\"odd\\name";
        let parser = sandbox_profile(&Policy::Parser, engine, work);
        assert!(parser.starts_with("(version 1)\n(deny default)\n"));
        assert!(!parser.contains("network"));
        assert!(!parser.contains("iokit-open"));
        // Paths are quoted, quotes and backslashes escaped.
        assert!(parser.contains(r#"(subpath "/private/var/folders/x/T/enigm-scan-\"odd\\name")"#));
        assert!(parser.contains("(allow file-write* (subpath \"/private/var"));
        let iphone = sandbox_profile(&Policy::Iphone, engine, work);
        assert!(
            iphone.contains(r#"(remote unix-socket (path-literal "/private/var/run/usbmuxd"))"#)
        );
        assert!(!iphone.contains("remote ip"));
        let port = AdbEndpoint::Port(40123);
        let server = sandbox_profile(
            &Policy::AdbServer {
                endpoint: port.clone(),
            },
            engine,
            work,
        );
        assert!(server.contains(r#"(allow network-bind (local ip "localhost:40123"))"#));
        assert!(server.contains("(allow iokit-open)"));
        let client = sandbox_profile(&Policy::AdbClient { endpoint: port }, engine, work);
        assert!(client.contains(r#"(allow network-outbound (remote ip "localhost:40123"))"#));
        assert!(!client.contains("network-bind") && !client.contains("iokit-open"));
        let socket = AdbEndpoint::Socket("/private/var/folders/x/T/enigm-adb-1/adb.sock".into());
        let socket_server = sandbox_profile(
            &Policy::AdbServer {
                endpoint: socket.clone(),
            },
            engine,
            work,
        );
        assert!(socket_server.contains(
            r#"(allow network-bind (local unix-socket (path-literal "/private/var/folders/x/T/enigm-adb-1/adb.sock")))"#
        ));
        assert!(socket_server.contains("(allow iokit-open)"));
        assert!(!socket_server.contains("ip \"localhost"));
        let socket_client = sandbox_profile(&Policy::AdbClient { endpoint: socket }, engine, work);
        assert!(socket_client.contains(
            r#"(allow network-outbound (remote unix-socket (path-literal "/private/var/folders/x/T/enigm-adb-1/adb.sock")))"#
        ));
        assert!(!socket_client.contains("network-bind") && !socket_client.contains("iokit-open"));
        for profile in [parser, iphone, server, client, socket_server, socket_client] {
            assert!(balanced(&profile), "{profile}");
        }
    }
}
