pub use crate::confine::{AdbEndpoint, Policy};
use enigm_scan_core::fresh_file;
use std::{
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
#[cfg(target_os = "linux")]
use std::{
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::net::UnixStream,
    },
    sync::Arc,
};
pub struct Output {
    pub code: Option<i32>,
    /// The signal that ended the process (Unix), e.g. a resource limit.
    pub signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
pub(crate) const MAX_OUTPUT: usize = 16 * 1024 * 1024;
/// Largest file an engine may write. Evidence writers (USB acquisition and
/// backup decryption) reproduce device files, which can exceed 2 GiB; their
/// disk use is bounded separately by free-space guards. A fixed 2 GiB limit
/// made the iPhone adapter fail with EFBIG (Python ignores SIGXFSZ) and close
/// the USB connection when the phone sent a larger backup file.
const DEFAULT_FILE_LIMIT: u64 = 2 * 1024 * 1024 * 1024;
const EVIDENCE_FILE_LIMIT: u64 = 256 * 1024 * 1024 * 1024;
/// CPU time allowed to an engine. The wall-clock deadline is the real bound;
/// the CPU limit only stops runaway work and must never be shorter than the
/// deadline. A fixed 900 s limit would kill (SIGXCPU) an iPhone copy after
/// about 40-60 minutes (measured: 76 s of CPU per 5 minutes over USB 2.0),
/// long before its four-hour deadline.
#[cfg_attr(windows, allow(dead_code))]
fn cpu_limit_seconds(timeout: Duration) -> u64 {
    timeout.as_secs().saturating_add(60).max(900)
}
/// The last bytes a monitored program wrote, for an observer that reads its
/// own progress lines (ADB's percentage) while it runs.
type Tail = std::sync::Arc<std::sync::Mutex<Vec<u8>>>;
/// Called while a monitored program runs, with the last bytes it wrote. An
/// error stops the whole process tree and is returned to the caller.
type Observer<'a> = &'a dyn Fn(&[u8]) -> Result<(), String>;
const TAIL_BYTES: usize = 512;

/// Linux grants the iPhone engine connected usbmuxd descriptors rather than
/// permission to connect to arbitrary pathname sockets. The child endpoint is
/// inherited across exec; the parent endpoint never enters the sandbox.
#[cfg(target_os = "linux")]
struct UsbmuxBroker {
    parent: UnixStream,
    child: UnixStream,
}

#[cfg(target_os = "linux")]
impl UsbmuxBroker {
    fn new() -> std::io::Result<Self> {
        let (parent, child) = UnixStream::pair()?;
        let child = if child.as_raw_fd() > libc::STDERR_FILENO {
            child
        } else {
            // A desktop launch may begin with a standard descriptor closed.
            // Keep the capability away from stdin/stdout/stderr, which Command
            // replaces while preparing the engine.
            // SAFETY: fcntl duplicates a live descriptor and returns a new one
            // owned here; from_raw_fd takes that sole ownership.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let duplicate = unsafe {
                libc::fcntl(
                    child.as_raw_fd(),
                    libc::F_DUPFD_CLOEXEC,
                    libc::STDERR_FILENO + 1,
                )
            };
            if duplicate < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: duplicate is a fresh descriptor returned by fcntl.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { UnixStream::from_raw_fd(duplicate) }
        };
        Ok(Self { parent, child })
    }

    fn child_fd(&self) -> RawFd {
        self.child.as_raw_fd()
    }

    fn start(self) -> std::io::Result<RunningUsbmuxBroker> {
        let Self { parent, child } = self;
        let channel = Arc::new(parent);
        let worker_channel = Arc::clone(&channel);
        let worker = std::thread::Builder::new()
            .name("usbmux-broker".into())
            .spawn(move || serve_usbmux(worker_channel))?;
        // Only the exec'd engine may retain the other endpoint.
        drop(child);
        Ok(RunningUsbmuxBroker {
            channel,
            worker: Some(worker),
        })
    }
}

#[cfg(target_os = "linux")]
struct RunningUsbmuxBroker {
    channel: Arc<UnixStream>,
    worker: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl Drop for RunningUsbmuxBroker {
    fn drop(&mut self) {
        let _ = self.channel.shutdown(std::net::Shutdown::Both);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(target_os = "linux")]
fn serve_usbmux(channel: Arc<UnixStream>) {
    let mut request = [0u8; 1];
    loop {
        let mut reader = channel.as_ref();
        if reader.read_exact(&mut request).is_err() {
            return;
        }
        if request != *b"C" {
            if send_broker_failure(channel.as_raw_fd()).is_err() {
                return;
            }
            continue;
        }
        let usbmux = UnixStream::connect("/var/run/usbmuxd")
            .or_else(|_| UnixStream::connect("/run/usbmuxd"));
        match usbmux {
            Ok(usbmux) => {
                if send_descriptor(channel.as_raw_fd(), usbmux.as_raw_fd()).is_err() {
                    return;
                }
            }
            Err(_) => {
                if send_broker_failure(channel.as_raw_fd()).is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn send_broker_failure(channel: RawFd) -> std::io::Result<()> {
    let response = *b"E";
    // SAFETY: response is valid for its one-byte length and MSG_NOSIGNAL
    // prevents a closed engine channel from signalling the runtime.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe {
        libc::send(
            channel,
            response.as_ptr().cast(),
            response.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    if sent == response.len() as isize {
        Ok(())
    } else if sent < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "short broker response",
        ))
    }
}

#[cfg(target_os = "linux")]
fn send_descriptor(channel: RawFd, descriptor: RawFd) -> std::io::Result<()> {
    let mut response = *b"F";
    let mut vector = libc::iovec {
        iov_base: response.as_mut_ptr().cast(),
        iov_len: response.len(),
    };
    // usize gives this ancillary buffer at least cmsghdr alignment.
    let mut control = [0usize; 8];
    // SAFETY: message points to live response/control storage for sendmsg;
    // CMSG_SPACE/LEN define the bounds used for the one RawFd payload.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sent = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
        let header = libc::CMSG_FIRSTHDR(&message);
        if header.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing descriptor header",
            ));
        }
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
        std::ptr::write(libc::CMSG_DATA(header).cast::<RawFd>(), descriptor);
        libc::sendmsg(channel, &message, libc::MSG_NOSIGNAL)
    };
    if sent == response.len() as isize {
        Ok(())
    } else if sent < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "short descriptor response",
        ))
    }
}

fn drain(mut stream: impl Read, tail: Option<Tail>) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if let Some(Ok(mut last)) = tail.as_ref().map(|t| t.lock()) {
                    last.extend_from_slice(&chunk[..n]);
                    let excess = last.len().saturating_sub(TAIL_BYTES);
                    last.drain(..excess);
                }
                let remaining = MAX_OUTPUT - kept.len();
                kept.extend_from_slice(&chunk[..n.min(remaining)])
            }
        }
    }
    kept
}
/// Asks the iPhone transport to end by itself, which it does by revoking the
/// pairing it made with the phone; killed, it would leave the phone trusting
/// a computer that no longer has the key. It is given this long.
const STOP_COPY: &str = "stop-copy";
const STOP_GRACE: Duration = Duration::from_secs(8);
fn stop_copy(workspace: &Path, child: &mut Running) {
    if fresh_file::write(workspace, STOP_COPY, b"stop").is_err() {
        return;
    }
    let asked = Instant::now();
    while asked.elapsed() < STOP_GRACE {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
/// Programs and arguments come only from fixed adapters after catalog verification.
/// Pipes are drained concurrently and capped; no private stdout is logged.
pub fn run(
    executable: &Path,
    args: &[String],
    workspace: &Path,
    cancel: &AtomicBool,
    timeout: Duration,
    policy: Policy,
) -> Result<Output, String> {
    run_with_usb(executable, args, workspace, cancel, timeout, true, policy)
}
pub(crate) fn run_with_usb(
    executable: &Path,
    args: &[String],
    workspace: &Path,
    cancel: &AtomicBool,
    timeout: Duration,
    usb: bool,
    policy: Policy,
) -> Result<Output, String> {
    run_inner(
        executable,
        args,
        workspace,
        cancel,
        timeout,
        usb,
        None,
        None,
        DEFAULT_FILE_LIMIT,
        policy,
    )
}
/// Secret input travels over an anonymous pipe, never argv or the environment.
pub(crate) fn run_with_input(
    executable: &Path,
    args: &[String],
    workspace: &Path,
    cancel: &AtomicBool,
    timeout: Duration,
    input: &[u8],
    policy: Policy,
) -> Result<Output, String> {
    if input.len() > 4096 {
        return Err("secret_input_invalid".into());
    }
    run_inner(
        executable,
        args,
        workspace,
        cancel,
        timeout,
        true,
        Some(input),
        None,
        EVIDENCE_FILE_LIMIT,
        policy,
    )
}
/// Observe only fixed adapter status while retaining cancellation and process
/// isolation. The observer gets the last bytes the program wrote.
pub(crate) fn run_monitored(
    executable: &Path,
    args: &[String],
    workspace: &Path,
    cancel: &AtomicBool,
    timeout: Duration,
    observe: &dyn Fn(&[u8]) -> Result<(), String>,
    policy: Policy,
) -> Result<Output, String> {
    run_inner(
        executable,
        args,
        workspace,
        cancel,
        timeout,
        true,
        None,
        Some(observe),
        EVIDENCE_FILE_LIMIT,
        policy,
    )
}
// The private worker behind the public run_* helpers, which fix most of
// these per use.
#[allow(clippy::too_many_arguments)]
fn run_inner(
    executable: &Path,
    args: &[String],
    workspace: &Path,
    cancel: &AtomicBool,
    timeout: Duration,
    usb: bool,
    input: Option<&[u8]>,
    observe: Option<Observer>,
    file_limit: u64,
    policy: Policy,
) -> Result<Output, String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("cancelled".into());
    }
    // macOS has no Linux-style parent-death signal. For the owned foreground
    // ADB server, a fixed shell guard watches a pipe whose writer lives here.
    // EOF on application exit/crash terminates the server; arguments stay data.
    let parent_watch = cfg!(target_os = "macos")
        && args.len() == 4
        && args[0] == "-L"
        && args[2] == "server"
        && args[3] == "nodaemon";
    let (program, leading): (&Path, Vec<std::ffi::OsString>) = if parent_watch {
        (
            Path::new("/bin/sh"),
            vec![
                "-c".into(),
                "\"$@\" </dev/null & server=$!; IFS= read -r guard; kill -TERM \"$server\" 2>/dev/null; wait \"$server\"".into(),
                "enigm-adb-guard".into(),
                executable.into(),
            ],
        )
    } else {
        (executable, Vec::new())
    };
    // macOS: the engine (and the adb server's guard) start under Apple's
    // sandbox, with the profile of this engine's policy.
    #[cfg(target_os = "macos")]
    let sandbox = crate::confine::profile(
        &policy,
        executable.parent().unwrap_or(Path::new("/")),
        workspace,
    );
    #[cfg(not(target_os = "macos"))]
    let sandbox: Option<String> = None;
    let mut cmd = match sandbox {
        Some(profile) => {
            let mut command = Command::new(crate::confine::SANDBOX_EXEC);
            command.arg("-p").arg(profile).arg(program);
            command
        }
        None => Command::new(program),
    };
    #[cfg(target_os = "linux")]
    let usbmux_broker = if policy == Policy::Iphone {
        Some(UsbmuxBroker::new().map_err(|_| "engine_start_failed")?)
    } else {
        None
    };
    cmd.args(leading)
        .args(args)
        .current_dir(workspace)
        .env_clear()
        .stdin(if parent_watch || input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The engine's whole environment, built once: the command takes it, and
    // so does a Windows container, which needs it as a block.
    let mut environment: Vec<(String, std::ffi::OsString)> = Vec::new();
    let mut set = |key: &str, value: std::ffi::OsString| environment.push((key.into(), value));
    for key in ["SYSTEMROOT", "WINDIR", "COMSPEC"] {
        if let Some(value) = std::env::var_os(key) {
            set(key, value);
        }
    }
    set("HOME", workspace.into());
    set("USERPROFILE", workspace.into());
    set("XDG_CONFIG_HOME", workspace.join("config").into());
    set("XDG_CACHE_HOME", workspace.join("cache").into());
    // Python, PyInstaller and native helpers must keep temporary files inside
    // the session directory so its cleanup includes their scratch data.
    let temporary = workspace.join("temporary");
    std::fs::create_dir_all(&temporary).map_err(|_| "workspace_failed")?;
    for key in ["TMPDIR", "TMP", "TEMP"] {
        set(key, temporary.clone().into());
    }
    set("ADB_USB", if usb { "1" } else { "0" }.into());
    set("ADB_MDNS", "0".into());
    set("ADB_MDNS_AUTO_CONNECT", "0".into());
    set("ADB_EMU", "0".into());
    set("ANDROID_USER_HOME", workspace.join(".android").into());
    // Lets adapters stop (and remove what they wrote) if this application
    // exits while they run: macOS has no parent-death signal, so an iPhone
    // copy otherwise continued orphaned into an unmanaged workspace.
    set("ENIGM_PARENT_PID", std::process::id().to_string().into());
    set("MVT_NETWORK_ACCESS_ALLOWED", "false".into());
    set("ENIGM_MVT_COVERAGE", "1".into());
    set("MVT_CONFIG_FOLDER", workspace.join("mvt-config").into());
    set("MVT_NO_CHECK_UPDATES", "1".into());
    set("PYTHONNOUSERSITE", "1".into());
    set("PYTHONUTF8", "1".into());
    set("PYTHONPATH", "".into());
    // A minimal PATH prevents evidence directories from supplying commands.
    #[cfg(unix)]
    set("PATH", "/usr/bin:/bin".into());
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SYSTEMROOT") {
        set("PATH", Path::new(&root).join("System32").into());
    }
    #[cfg(target_os = "linux")]
    if let Some(broker) = &usbmux_broker {
        set(
            "ENIGM_USBMUX_BROKER_FD",
            broker.child_fd().to_string().into(),
        );
    }
    for (key, value) in &environment {
        cmd.env(key, value);
    }
    // The engines are console programs started by a window-only app: without
    // this flag Windows opens a console for each one, and Windows 11 hands
    // that console to the Terminal, which fails to start it.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        let parent_pid = std::process::id();
        #[cfg(target_os = "linux")]
        let usbmux_broker_fd = usbmux_broker.as_ref().map(UsbmuxBroker::child_fd);
        let cpu_seconds = cpu_limit_seconds(timeout) as libc::rlim_t;
        // Built here: nothing may allocate in the child before exec.
        #[cfg(target_os = "linux")]
        let confinement = crate::confine::Prepared::new(
            &policy,
            executable.parent().unwrap_or(Path::new("/")),
            workspace,
        );
        let file_bytes = file_limit as libc::rlim_t;
        // SAFETY: between fork and exec the closure only makes async-signal-safe
        // system calls (prctl, getppid, fcntl, setrlimit,
        // landlock_restrict_self) and allocates nothing: the confinement was
        // prepared before the fork.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(target_os = "linux")]
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                    || libc::getppid() as u32 != parent_pid
                {
                    // The parent is gone or cannot be watched. No allocation
                    // here: only a raw OS error is safe between fork and exec.
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                #[cfg(target_os = "linux")]
                if let Some(fd) = usbmux_broker_fd {
                    // Clear close-on-exec only in the forked child, avoiding a
                    // capability leak to processes spawned by other threads.
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                let cpu = libc::rlimit {
                    rlim_cur: cpu_seconds,
                    rlim_max: cpu_seconds,
                };
                if libc::setrlimit(libc::RLIMIT_CPU, &cpu) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let file = libc::rlimit {
                    rlim_cur: file_bytes,
                    rlim_max: file_bytes,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &file) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                #[cfg(target_os = "linux")]
                confinement.apply()?;
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    let _ = file_limit;
    let Spawned {
        mut child,
        stdin: mut lifetime_pipe,
        stdout: out,
        stderr: err,
        #[cfg(windows)]
        mut job,
    } = spawn(cmd, &policy, executable, args, workspace, &environment)?;
    #[cfg(target_os = "linux")]
    let _usbmux_broker = if let Some(broker) = usbmux_broker {
        match broker.start() {
            Ok(broker) => Some(broker),
            Err(_) => {
                child.kill_group();
                child.kill();
                let _ = child.wait();
                return Err("engine_start_failed".into());
            }
        }
    } else {
        None
    };
    // Without input or a guard to keep alive, the engine reads end of file.
    if input.is_none() && !parent_watch {
        lifetime_pipe = None;
    }
    let tail: Option<Tail> = observe.map(|_| Tail::default());
    let (out_tail, err_tail) = (tail.clone(), tail.clone());
    let stdout = std::thread::spawn(move || drain(out, out_tail));
    let stderr = std::thread::spawn(move || drain(err, err_tail));
    if let Some(input) = input {
        // At most one pipe-buffer of input; output is already being drained.
        // Close stdin immediately so the fixed adapter can read through EOF.
        let mut pipe = lifetime_pipe.take().ok_or("engine_pipe_failed")?;
        if pipe.write_all(input).is_err() {
            child.kill();
            let _ = child.wait();
            return Err("engine_pipe_failed".into());
        }
    }
    let copying_iphone = policy == Policy::Iphone && args.first().is_some_and(|a| a == "backup");
    let started = Instant::now();
    let mut failure: Option<String> = None;
    let mut observed = Instant::now();
    let status = loop {
        if observed.elapsed() >= Duration::from_millis(250) {
            if let Some(observe) = observe {
                let last = tail
                    .as_ref()
                    .and_then(|t| t.lock().ok().map(|b| b.clone()))
                    .unwrap_or_default();
                if let Err(reason) = observe(&last) {
                    failure = Some(reason);
                }
            }
            observed = Instant::now();
        }
        if failure.is_none() && (cancel.load(Ordering::SeqCst) || started.elapsed() >= timeout) {
            failure = Some(
                if cancel.load(Ordering::SeqCst) {
                    "cancelled"
                } else {
                    "engine_timeout"
                }
                .into(),
            );
        }
        if failure.is_some() {
            if copying_iphone {
                stop_copy(workspace, &mut child);
            }
            child.kill_group();
            #[cfg(windows)]
            drop(job.take());
            child.kill();
            break child.wait().map_err(|_| "engine_wait_failed")?;
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => {
                child.kill();
                let _ = child.wait();
                return Err("engine_wait_failed".into());
            }
        }
    };
    // Kill descendants retaining inherited pipes after the parent exits.
    child.kill_group();
    #[cfg(windows)]
    drop(job.take());
    drop(lifetime_pipe);
    let out = stdout.join().unwrap_or_default();
    let err = stderr.join().unwrap_or_default();
    if let Some(reason) = failure {
        return Err(reason);
    }
    Ok(Output {
        code: status.code,
        signal: status.signal,
        stdout: out,
        stderr: err,
    })
}

/// How an engine ended.
struct Exit {
    code: Option<i32>,
    signal: Option<i32>,
}
impl From<std::process::ExitStatus> for Exit {
    fn from(status: std::process::ExitStatus) -> Self {
        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal()
        };
        #[cfg(not(unix))]
        let signal = None;
        Self {
            code: status.code(),
            signal,
        }
    }
}
/// A running engine: an ordinary child, or one inside a Windows container.
enum Running {
    Child(std::process::Child),
    #[cfg(windows)]
    Contained(crate::windows_container::Contained),
}
impl Running {
    fn try_wait(&mut self) -> std::io::Result<Option<Exit>> {
        match self {
            Running::Child(child) => Ok(child.try_wait()?.map(Exit::from)),
            #[cfg(windows)]
            Running::Contained(child) => Ok(child.try_wait()?.map(|code| Exit {
                code: Some(code),
                signal: None,
            })),
        }
    }
    fn wait(&mut self) -> std::io::Result<Exit> {
        match self {
            Running::Child(child) => child.wait().map(Exit::from),
            #[cfg(windows)]
            Running::Contained(child) => child.wait().map(|code| Exit {
                code: Some(code),
                signal: None,
            }),
        }
    }
    fn kill(&mut self) {
        match self {
            Running::Child(child) => {
                let _ = child.kill();
            }
            #[cfg(windows)]
            Running::Contained(child) => child.kill(),
        }
    }
    /// Unix: ends the whole process group, descendants included.
    fn kill_group(&self) {
        // On Unix every engine is an ordinary child.
        #[cfg(unix)]
        {
            let Running::Child(child) = self;
            // SAFETY: kill takes plain integers; the group is the one created for this child.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
        }
    }
}
struct Spawned {
    child: Running,
    stdin: Option<Box<dyn Write + Send>>,
    stdout: Box<dyn Read + Send>,
    stderr: Box<dyn Read + Send>,
    #[cfg(windows)]
    job: Option<crate::windows_job::Job>,
}
/// Starts the engine: on Windows, MVT inside its container; otherwise (and
/// where the container is unavailable) as an ordinary child.
#[cfg_attr(not(windows), allow(unused_variables))]
fn spawn(
    mut cmd: Command,
    policy: &Policy,
    executable: &Path,
    args: &[String],
    workspace: &Path,
    environment: &[(String, std::ffi::OsString)],
) -> Result<Spawned, String> {
    #[cfg(windows)]
    if matches!(policy, Policy::Parser) && crate::windows_container::available() {
        let mut job = None;
        let (child, pipes) =
            crate::windows_container::spawn(executable, args, workspace, environment, |handle| {
                job = Some(crate::windows_job::Job::attach(handle)?);
                Ok(())
            })?;
        return Ok(Spawned {
            child: Running::Contained(child),
            stdin: Some(Box::new(pipes.stdin)),
            stdout: Box::new(pipes.stdout),
            stderr: Box::new(pipes.stderr),
            job,
        });
    }
    let mut child = cmd.spawn().map_err(|_| "engine_start_failed")?;
    #[cfg(windows)]
    let job = {
        use std::os::windows::io::AsRawHandle;
        match crate::windows_job::Job::attach(child.as_raw_handle() as _) {
            Ok(job) => Some(job),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    };
    let stdin = child
        .stdin
        .take()
        .map(|pipe| Box::new(pipe) as Box<dyn Write + Send>);
    let stdout = Box::new(child.stdout.take().ok_or("engine_pipe_failed")?);
    let stderr = Box::new(child.stderr.take().ok_or("engine_pipe_failed")?);
    Ok(Spawned {
        child: Running::Child(child),
        stdin,
        stdout,
        stderr,
        #[cfg(windows)]
        job,
    })
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn private_input_is_delivered_and_closed() {
        let work = tempfile::tempdir().unwrap();
        let input = "synthetic-pässword\nwith newline".as_bytes();
        let result = run_with_input(
            Path::new("/bin/cat"),
            &[],
            work.path(),
            &AtomicBool::new(false),
            Duration::from_secs(2),
            input,
            Policy::Parser,
        )
        .unwrap();
        assert_eq!(result.code, Some(0));
        assert_eq!(result.stdout, input);
        assert!(result.stderr.is_empty());
    }
    #[test]
    fn cancellation_prevents_spawn() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            run(
                Path::new("/bin/true"),
                &[],
                d.path(),
                &AtomicBool::new(true),
                Duration::from_secs(1),
                Policy::Parser,
            )
            .err()
            .unwrap(),
            "cancelled"
        )
    }
    #[test]
    fn timeouts_terminate_processes() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            run(
                Path::new("/bin/sleep"),
                &["10".into()],
                d.path(),
                &AtomicBool::new(false),
                Duration::from_millis(50),
                Policy::Parser,
            )
            .err()
            .unwrap(),
            "engine_timeout"
        )
    }
    fn limits(run: impl Fn(&[String], &Path) -> Output) -> (u64, u64) {
        let d = tempfile::tempdir().unwrap();
        let out = run(&["-c".into(), "ulimit -t; ulimit -f".into()], d.path());
        let text = String::from_utf8(out.stdout).unwrap();
        let values: Vec<u64> = text.lines().map(|v| v.trim().parse().unwrap()).collect();
        // `ulimit -f` counts 512- or 1024-byte blocks depending on the shell.
        (values[0], values[1])
    }
    #[test]
    fn long_engines_get_cpu_time_for_their_whole_deadline() {
        // Regression: fixed 900 s CPU and 2 GiB file limits interrupted long
        // iPhone copies (four-hour deadline).
        let four_hours = Duration::from_secs(4 * 3600);
        let (cpu, file) = limits(|args, work| {
            run_monitored(
                Path::new("/bin/sh"),
                args,
                work,
                &AtomicBool::new(false),
                four_hours,
                &|_| Ok(()),
                Policy::Parser,
            )
            .unwrap()
        });
        assert!(cpu >= four_hours.as_secs(), "cpu limit {cpu}");
        let evidence_file = file;
        // Short engines keep the original bounds.
        let (cpu, file) = limits(|args, work| {
            run(
                Path::new("/bin/sh"),
                args,
                work,
                &AtomicBool::new(false),
                Duration::from_secs(15),
                Policy::Parser,
            )
            .unwrap()
        });
        assert_eq!(cpu, 900);
        assert!(file > 0);
        // Evidence writers may write 256 GiB files; others keep 2 GiB.
        assert_eq!(evidence_file, file * 128);
        assert_eq!(cpu_limit_seconds(Duration::from_secs(2 * 3600)), 7260);
    }
    #[test]
    fn signal_terminations_are_reported() {
        let d = tempfile::tempdir().unwrap();
        let out = run(
            Path::new("/bin/sh"),
            &["-c".into(), "kill -XCPU $$".into()],
            d.path(),
            &AtomicBool::new(false),
            Duration::from_secs(5),
            Policy::Parser,
        )
        .unwrap();
        assert_eq!((out.code, out.signal), (None, Some(libc::SIGXCPU)));
    }
    #[test]
    fn environment_does_not_inherit_secrets() {
        let d = tempfile::tempdir().unwrap();
        let result = run(
            Path::new("/usr/bin/env"),
            &[],
            d.path(),
            &AtomicBool::new(false),
            Duration::from_secs(2),
            Policy::Parser,
        )
        .unwrap();
        let out = String::from_utf8(result.stdout).unwrap();
        assert!(!out.contains("CLOUDFLARE"));
        assert!(!out.contains("GITHUB_TOKEN"));
        assert!(out
            .lines()
            .any(|line| line == format!("ENIGM_PARENT_PID={}", std::process::id())));
        for key in ["TMPDIR", "TMP", "TEMP"] {
            assert!(out
                .lines()
                .any(|line| line == format!("{key}={}", d.path().join("temporary").display())));
        }
        assert_eq!(result.code, Some(0))
    }

    /// Cancelled, the iPhone transport is asked to end first: only it can
    /// revoke the pairing it made with the phone.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_cancelled_iphone_copy_ends_by_itself() {
        use std::os::unix::fs::PermissionsExt;
        let engine = tempfile::tempdir().unwrap();
        let program = engine.path().join("transport");
        std::fs::write(
            &program,
            "#!/bin/sh\nwhile [ ! -e stop-copy ]; do sleep 0.05; done\necho revoked > ended\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let work = tempfile::tempdir().unwrap();
        // A transport that a phone took over could leave a link there.
        let elsewhere = engine.path().join("elsewhere");
        std::os::unix::fs::symlink(&elsewhere, work.path().join(STOP_COPY)).unwrap();
        let cancel = AtomicBool::new(false);
        let result = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(400));
                cancel.store(true, Ordering::SeqCst);
            });
            run(
                &program,
                &["backup".into(), "device-1".into()],
                work.path(),
                &cancel,
                Duration::from_secs(60),
                Policy::Iphone,
            )
        });
        assert_eq!(result.err().as_deref(), Some("cancelled"));
        assert!(work.path().join("ended").exists());
        assert!(!elsewhere.exists());
    }
}
