//! The app's own ADB session. On macOS and Linux, a transient ADB server on a
//! socket file in a private folder; on Windows, where ADB could only listen
//! on a loopback port, the app speaks ADB itself over the USB interface it
//! holds (`adb_direct`). Never uses or terminates the user's default server.
#[cfg(not(windows))]
use crate::process::AdbEndpoint;
use crate::{engines::Catalog, process};
#[cfg(not(windows))]
use std::{
    net::TcpListener,
    sync::{atomic::Ordering, Arc, Mutex},
    thread::JoinHandle,
    time::Instant,
};
use std::{
    net::TcpStream,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
};

/// Whether Android phones can be reached. Windows needs nothing packaged:
/// the app talks to the phone over USB itself. Elsewhere the packaged ADB
/// must be present and intact.
pub fn available(catalog: &Catalog) -> bool {
    cfg!(windows) || catalog.available("adb")
}
#[cfg(windows)]
pub struct Session(crate::adb_direct::session::Direct<crate::adb_direct::windows::WindowsUsb>);
#[cfg(windows)]
impl Session {
    pub fn start(_catalog: &Catalog) -> Result<Self, String> {
        Ok(Self(crate::adb_direct::session::Direct::new(
            crate::adb_direct::windows::WindowsUsb,
        )))
    }
    pub fn alive(&self) -> bool {
        self.0.alive()
    }
    pub fn shutdown(&self) -> bool {
        self.0.shutdown()
    }
    pub fn run(
        &self,
        _catalog: &Catalog,
        args: &[String],
        work: &Path,
        cancel: &AtomicBool,
        timeout: Duration,
    ) -> Result<process::Output, String> {
        self.0.run(args, work, cancel, timeout, None)
    }
    pub fn run_monitored(
        &self,
        _catalog: &Catalog,
        args: &[String],
        work: &Path,
        cancel: &AtomicBool,
        timeout: Duration,
        observe: &dyn Fn(&[u8]) -> Result<(), String>,
    ) -> Result<process::Output, String> {
        self.0.run(args, work, cancel, timeout, Some(observe))
    }
}

#[cfg(not(windows))]
pub struct Session {
    endpoint: AdbEndpoint,
    stop: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<Result<process::Output, String>>>>,
    /// Marks the private HOME as in use (see `session::hold`); released
    /// before the folder is removed.
    lock: Mutex<Option<std::fs::File>>,
    work: Mutex<Option<Arc<tempfile::TempDir>>>,
}
#[cfg(not(windows))]
impl Session {
    pub fn start(catalog: &Catalog) -> Result<Self, String> {
        Self::start_with_usb(catalog, true)
    }
    fn start_with_usb(catalog: &Catalog, usb: bool) -> Result<Self, String> {
        Self::start_on(catalog, usb, false)
    }
    /// `port` asks for a loopback port even where a socket file would do.
    fn start_on(catalog: &Catalog, usb: bool, port: bool) -> Result<Self, String> {
        let (program, _) = catalog.resolve("adb")?;
        let work = Arc::new(private_workspace()?);
        let lock = crate::session::hold(work.path()).map_err(|_| "workspace_failed")?;
        let endpoint = endpoint(work.path(), port)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let thread_work = work.clone();
        let thread_endpoint = endpoint.clone();
        let worker = std::thread::spawn(move || {
            process::run_with_usb(
                &program,
                &server_arguments(&thread_endpoint),
                thread_work.path(),
                &thread_stop,
                // The person may leave a phone ready for hours before pressing
                // Start, and the scan itself takes time.
                Duration::from_secs(48 * 3600),
                usb,
                process::Policy::AdbServer {
                    endpoint: thread_endpoint,
                },
            )
        });
        let session = Self {
            endpoint,
            stop,
            worker: Mutex::new(Some(worker)),
            lock: Mutex::new(Some(lock)),
            work: Mutex::new(Some(work)),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if !session.alive() {
                return Err("adb_server_failed".into());
            }
            if accepts(&session.endpoint) {
                return Ok(session);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("adb_server_timeout".into())
    }
    pub fn alive(&self) -> bool {
        !self.stop.load(Ordering::SeqCst)
            && self
                .worker
                .lock()
                .ok()
                .is_some_and(|worker| worker.as_ref().is_some_and(|worker| !worker.is_finished()))
    }
    pub fn shutdown(&self) -> bool {
        self.stop.store(true, Ordering::SeqCst);
        let Ok(mut worker) = self.worker.lock() else {
            return false;
        };
        if let Some(worker) = worker.take() {
            let _ = worker.join();
        }
        if let Ok(mut lock) = self.lock.lock() {
            lock.take();
        }
        let Ok(mut work) = self.work.lock() else {
            return false;
        };
        match work.take() {
            Some(work) => Arc::try_unwrap(work)
                .map(|work| work.close().is_ok())
                .unwrap_or(false),
            None => true,
        }
    }
    pub fn run(
        &self,
        catalog: &Catalog,
        args: &[String],
        work: &Path,
        cancel: &AtomicBool,
        timeout: Duration,
    ) -> Result<process::Output, String> {
        if !self.alive() {
            return Err("adb_session_expired".into());
        }
        let (program, _) = catalog.resolve("adb")?;
        process::run(
            &program,
            &client_arguments(&self.endpoint, args),
            work,
            cancel,
            timeout,
            process::Policy::AdbClient {
                endpoint: self.endpoint.clone(),
            },
        )
    }
}
#[cfg(not(windows))]
impl Session {
    /// Like `run`, calling `observe` about once a second while it runs.
    pub fn run_monitored(
        &self,
        catalog: &Catalog,
        args: &[String],
        work: &Path,
        cancel: &AtomicBool,
        timeout: Duration,
        observe: &dyn Fn(&[u8]) -> Result<(), String>,
    ) -> Result<process::Output, String> {
        if !self.alive() {
            return Err("adb_session_expired".into());
        }
        let (program, _) = catalog.resolve("adb")?;
        process::run_monitored(
            &program,
            &client_arguments(&self.endpoint, args),
            work,
            cancel,
            timeout,
            observe,
            process::Policy::AdbClient {
                endpoint: self.endpoint.clone(),
            },
        )
    }
}
#[cfg(not(windows))]
/// The session's folder, open to this user only. On Unix its socket must fit
/// a socket path, so a temporary folder whose path is too long is replaced by
/// `/tmp`: the folder itself is still private, and ADB never needs a port.
fn private_workspace() -> Result<tempfile::TempDir, String> {
    let base = workspace_base(std::env::temp_dir());
    crate::session::private_dir("enigm-adb-", &base).map_err(|_| "workspace_failed".into())
}
/// Every folder that may hold a session's folder, for removing the folders of
/// earlier runs that were killed: the temporary folder and, on Unix, `/tmp`,
/// where a session goes when the temporary folder's path is too long.
pub fn session_bases() -> Vec<PathBuf> {
    let temp = std::env::temp_dir();
    let mut bases = vec![temp.clone()];
    let tmp = PathBuf::from("/tmp");
    if cfg!(unix) && tmp != temp {
        bases.push(tmp);
    }
    bases
}
#[cfg(not(windows))]
/// Where the session's folder goes: the temporary folder, or on Unix `/tmp`
/// when a socket inside the temporary folder would be too long.
fn workspace_base(temp: PathBuf) -> PathBuf {
    // "enigm-adb-" and the random part tempfile adds, then "/adb.sock".
    let longest = temp.join("enigm-adb-XXXXXX").join("adb.sock");
    if cfg!(unix)
        && longest
            .to_str()
            .is_none_or(|path| path.len() > MAX_SOCKET_PATH)
    {
        return PathBuf::from("/tmp");
    }
    temp
}
/// Whether another ADB server (Android Studio's, or one a terminal started)
/// is running on this computer. It takes the phone for itself, and then this
/// session's server never sees it; it is never stopped from here.
pub fn another_server_running() -> bool {
    let port = std::env::var("ANDROID_ADB_SERVER_PORT")
        .ok()
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(5037);
    listening(port)
}
fn listening(port: u16) -> bool {
    TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(300),
    )
    .is_ok()
}
#[cfg(not(windows))]
/// The longest socket path every system accepts (macOS allows 104 bytes).
const MAX_SOCKET_PATH: usize = 100;
#[cfg(not(windows))]
/// Where the server listens: on Unix, a socket file in the private folder,
/// which only this user can open, and never a port (`private_workspace` keeps
/// the path short enough). Windows ADB has no socket files, so it listens on a
/// loopback port only for the length of the session.
fn endpoint(work: &Path, port: bool) -> Result<AdbEndpoint, String> {
    let socket = work.join("adb.sock");
    if !port && cfg!(unix) {
        let fits = socket
            .to_str()
            .is_some_and(|path| path.len() <= MAX_SOCKET_PATH);
        return if fits {
            Ok(AdbEndpoint::Socket(socket))
        } else {
            Err("adb_socket_unavailable".into())
        };
    }
    let reservation = TcpListener::bind("127.0.0.1:0").map_err(|_| "adb_port_unavailable")?;
    let port = reservation
        .local_addr()
        .map_err(|_| "adb_port_unavailable")?
        .port();
    Ok(AdbEndpoint::Port(port))
}
#[cfg(not(windows))]
/// Whether the server already accepts connections.
fn accepts(endpoint: &AdbEndpoint) -> bool {
    match endpoint {
        #[cfg(unix)]
        AdbEndpoint::Socket(path) => std::os::unix::net::UnixStream::connect(path).is_ok(),
        #[cfg(not(unix))]
        AdbEndpoint::Socket(_) => false,
        AdbEndpoint::Port(port) => TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], *port)),
            Duration::from_millis(100),
        )
        .is_ok(),
    }
}
#[cfg(not(windows))]
fn socket_spec(endpoint: &AdbEndpoint) -> String {
    match endpoint {
        AdbEndpoint::Socket(path) => format!("localfilesystem:{}", path.display()),
        AdbEndpoint::Port(port) => format!("tcp:{port}"),
    }
}
#[cfg(not(windows))]
fn server_arguments(endpoint: &AdbEndpoint) -> Vec<String> {
    vec![
        "-L".into(),
        socket_spec(endpoint),
        "server".into(),
        "nodaemon".into(),
    ]
}
#[cfg(not(windows))]
fn client_arguments(endpoint: &AdbEndpoint, args: &[String]) -> Vec<String> {
    let mut all: Vec<String> = match endpoint {
        // The explicit endpoint keeps clients on this session's private
        // socket instead of the shared default ADB server.
        AdbEndpoint::Socket(_) => vec!["-L".into(), socket_spec(endpoint)],
        // An explicit numeric host is treated as remote by ADB's server
        // launcher: if this owned server exits, clients fail instead of
        // creating a detached daemon.
        AdbEndpoint::Port(port) => vec![
            "-H".into(),
            "127.0.0.1".into(),
            "-P".into(),
            port.to_string(),
        ],
    };
    all.extend_from_slice(args);
    all
}
#[cfg(not(windows))]
impl Drop for Session {
    fn drop(&mut self) {
        self.shutdown();
    }
}
// The server is not used on Windows; the direct session has its own tests.
#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    fn packaged_catalog() -> Catalog {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../src-tauri/resources/engines")
            .canonicalize()
            .unwrap();
        Catalog::new(
            root.clone(),
            &std::fs::read(root.join("manifest.json")).unwrap(),
        )
        .unwrap()
    }
    /// The server answers its own clients, goes away with the session, and
    /// a client run afterwards neither succeeds nor starts another server.
    fn server_is_temporary_and_clients_cannot_restart_it(port: bool) {
        let catalog = packaged_catalog();
        let session = Session::start_on(&catalog, false, port).unwrap();
        let endpoint = session.endpoint.clone();
        assert_eq!(
            matches!(endpoint, AdbEndpoint::Port(_)),
            port || cfg!(not(unix))
        );
        let work = tempfile::tempdir().unwrap();
        let args = vec!["devices".into(), "-l".into()];
        let result = session
            .run(
                &catalog,
                &args,
                work.path(),
                &AtomicBool::new(false),
                Duration::from_secs(10),
            )
            .unwrap();
        assert_eq!(result.code, Some(0));
        assert_eq!(
            String::from_utf8(result.stdout).unwrap().trim(),
            "List of devices attached"
        );
        let private_path = session
            .work
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .path()
            .to_owned();
        assert!(session.shutdown());
        assert!(!private_path.exists());
        drop(session);
        assert!(!accepts(&endpoint));
        let (program, _) = catalog.resolve("adb").unwrap();
        let result = process::run_with_usb(
            &program,
            &client_arguments(&endpoint, &args),
            work.path(),
            &AtomicBool::new(false),
            Duration::from_secs(10),
            false,
            process::Policy::AdbClient {
                endpoint: endpoint.clone(),
            },
        )
        .unwrap();
        assert_ne!(result.code, Some(0));
        assert!(!accepts(&endpoint));
    }
    #[test]
    #[ignore = "requires the packaged official ADB binary; never enables USB"]
    fn packaged_server_on_a_private_socket_is_temporary() {
        server_is_temporary_and_clients_cannot_restart_it(false);
    }
    #[test]
    #[ignore = "requires the packaged official ADB binary; never enables USB"]
    fn packaged_server_on_a_loopback_port_is_temporary() {
        server_is_temporary_and_clients_cannot_restart_it(true);
    }
    #[test]
    fn another_server_is_seen_by_its_port() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(listening(server.local_addr().unwrap().port()));
        // Nothing ever listens on port 0; a port just freed could be taken
        // by another test running at the same time.
        assert!(!listening(0));
    }
    #[test]
    fn clients_use_the_sessions_own_endpoint() {
        assert_eq!(
            client_arguments(&AdbEndpoint::Port(43128), &["devices".into(), "-l".into()]),
            vec!["-H", "127.0.0.1", "-P", "43128", "devices", "-l"]
        );
        assert_eq!(
            client_arguments(
                &AdbEndpoint::Socket("/private/adb.sock".into()),
                &["devices".into()]
            ),
            vec!["-L", "localfilesystem:/private/adb.sock", "devices"]
        );
        assert_eq!(
            server_arguments(&AdbEndpoint::Port(43128)),
            vec!["-L", "tcp:43128", "server", "nodaemon"]
        );
    }
    #[test]
    fn a_socket_file_on_unix_and_never_a_port_there() {
        let short = endpoint(Path::new("/tmp/enigm-adb-x"), false).unwrap();
        assert_eq!(
            matches!(short, AdbEndpoint::Socket(_)),
            cfg!(unix),
            "{short:?}"
        );
        let long = endpoint(&Path::new("/tmp").join("a".repeat(120)), false);
        if cfg!(unix) {
            assert!(long.is_err(), "{long:?}");
        } else {
            assert!(matches!(long, Ok(AdbEndpoint::Port(_))));
        }
        assert!(matches!(
            endpoint(Path::new("/tmp/enigm-adb-x"), true).unwrap(),
            AdbEndpoint::Port(_)
        ));
    }
    #[test]
    fn a_long_temporary_folder_moves_the_session_to_tmp_on_unix() {
        let long = Path::new("/tmp").join("a".repeat(120));
        let base = workspace_base(long.clone());
        if cfg!(unix) {
            assert_eq!(base, PathBuf::from("/tmp"));
        } else {
            assert_eq!(base, long);
        }
        assert_eq!(
            workspace_base(PathBuf::from("/tmp/short")),
            PathBuf::from("/tmp/short")
        );
    }
    #[test]
    fn leftover_cleanup_covers_where_sessions_go() {
        let bases = session_bases();
        assert!(bases.contains(&std::env::temp_dir()));
        assert!(bases.contains(&workspace_base(std::env::temp_dir())));
        let long = Path::new("/tmp").join("a".repeat(120));
        if cfg!(unix) {
            assert!(bases.contains(&workspace_base(long)));
        }
    }
    #[cfg(unix)]
    #[test]
    fn the_session_folder_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let work = private_workspace().unwrap();
        let mode = std::fs::metadata(work.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let socket = work.path().join("adb.sock");
        assert!(socket.to_str().unwrap().len() <= MAX_SOCKET_PATH);
    }
}
