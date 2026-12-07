//! Owned transient ADB server. Never uses or terminates the user's default server.
use crate::{engines::Catalog, process, process::AdbEndpoint};
use std::{
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub struct Session {
    endpoint: AdbEndpoint,
    stop: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<Result<process::Output, String>>>>,
    /// Marks the private HOME as in use (see `session::hold`); released
    /// before the folder is removed.
    lock: Mutex<Option<std::fs::File>>,
    work: Mutex<Option<Arc<tempfile::TempDir>>>,
}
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
                Duration::from_secs(3600),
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
/// The session's folder, open to this user only: the default mode follows
/// the user's umask (often 0775 on Linux desktops), so it is set here.
fn private_workspace() -> Result<tempfile::TempDir, String> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("enigm-adb-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let work = builder.tempdir().map_err(|_| "workspace_failed")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(work.path())
            .map_err(|_| "workspace_failed")?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err("workspace_failed".into());
        }
    }
    Ok(work)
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
/// The longest socket path every system accepts (macOS allows 104 bytes).
const MAX_SOCKET_PATH: usize = 100;
/// Where the server listens: a socket file in the private folder, which only
/// this user can open, where ADB supports one; otherwise a loopback port as
/// before (Windows, or a folder whose path is too long for a socket).
fn endpoint(work: &Path, port: bool) -> Result<AdbEndpoint, String> {
    let socket = work.join("adb.sock");
    if !port
        && cfg!(unix)
        && socket
            .to_str()
            .is_some_and(|path| path.len() <= MAX_SOCKET_PATH)
    {
        return Ok(AdbEndpoint::Socket(socket));
    }
    let reservation = TcpListener::bind("127.0.0.1:0").map_err(|_| "adb_port_unavailable")?;
    let port = reservation
        .local_addr()
        .map_err(|_| "adb_port_unavailable")?
        .port();
    Ok(AdbEndpoint::Port(port))
}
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
fn socket_spec(endpoint: &AdbEndpoint) -> String {
    match endpoint {
        AdbEndpoint::Socket(path) => format!("localfilesystem:{}", path.display()),
        AdbEndpoint::Port(port) => format!("tcp:{port}"),
    }
}
fn server_arguments(endpoint: &AdbEndpoint) -> Vec<String> {
    vec![
        "-L".into(),
        socket_spec(endpoint),
        "server".into(),
        "nodaemon".into(),
    ]
}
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
impl Drop for Session {
    fn drop(&mut self) {
        self.shutdown();
    }
}
#[cfg(test)]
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
    fn a_socket_file_where_the_system_allows_one_and_a_port_otherwise() {
        let short = endpoint(Path::new("/tmp/enigm-adb-x"), false).unwrap();
        assert_eq!(
            matches!(short, AdbEndpoint::Socket(_)),
            cfg!(unix),
            "{short:?}"
        );
        let long = endpoint(&Path::new("/tmp").join("a".repeat(120)), false).unwrap();
        assert!(matches!(long, AdbEndpoint::Port(_)));
        assert!(matches!(
            endpoint(Path::new("/tmp/enigm-adb-x"), true).unwrap(),
            AdbEndpoint::Port(_)
        ));
    }
}
