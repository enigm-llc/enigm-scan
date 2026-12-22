//! The app's own ADB session over USB: it lists the phones' ADB interfaces,
//! holds each one exclusively, asks the person to allow USB debugging with a
//! public key made for this session, and then answers the same `adb`
//! commands the rest of the app sends to an ADB server (`devices -l`, and
//! `shell`, `pull` and `bugreport` for one phone). Nothing listens anywhere.
use super::protocol::{Connection, Error, Transport};
use crate::process::Output;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// Most output a command may return, as for a command run as a process.
const MAX_OUTPUT: usize = crate::process::MAX_OUTPUT;
/// How long a phone may ask the person to allow USB debugging. An ADB server
/// waits for as long as it runs; this session waits up to this long, then
/// the phone is "unauthorized" until it is plugged in again.
const APPROVAL: Duration = Duration::from_secs(30 * 60);
/// Called with the output so far while a command runs; an error stops it.
pub type Observe<'a> = &'a dyn Fn(&[u8]) -> Result<(), String>;
/// How often a running copy reports, so its size can be checked on disk.
const OBSERVE_EVERY: Duration = Duration::from_secs(1);

/// One ADB interface as the system lists it. `instance` and `location` (the
/// hub and port) identify it; nothing the phone says about itself does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub instance: String,
    pub location: String,
    pub path: String,
    /// Bound to the one driver setup whose refusals were measured (see
    /// `windows::held`); a refusal from any other driver proves nothing.
    pub validated: bool,
}

/// Why an interface could not be held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// Something else has it open (another ADB server, for instance).
    Busy,
    /// It could be opened, but nothing proves that no one else can open it.
    NotExclusive,
    /// It disappeared, or the system refused for another reason.
    Unavailable,
}

/// The system side: listing, opening and holding ADB interfaces, and making
/// the session's key.
pub trait Usb: Send + Sync + 'static {
    type Link: Transport + Send + 'static;
    fn interfaces(&self) -> Result<Vec<Interface>, String>;
    /// Opens the interface for this process alone and proves it.
    fn open(&self, interface: &Interface) -> Result<Self::Link, OpenError>;
    /// Proves again that no one else can open the interface while it is held.
    fn exclusive(&self, interface: &Interface) -> bool;
    /// A new public key in ADB's text form; its private part is never used.
    fn public_key(&self) -> Result<String, String>;
}

enum State<L: Transport> {
    /// Waiting for the person to allow USB debugging.
    Authorizing,
    Ready(Box<Connection<L>>),
    /// Declined, not answered in time, or the phone broke the protocol.
    Unauthorized,
    /// Held by something else, or not provably held by this session alone.
    Refused(OpenError),
}

struct Phone<L: Transport> {
    interface: Interface,
    state: Mutex<State<L>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

pub struct Direct<U: Usb> {
    usb: Arc<U>,
    phones: Mutex<HashMap<String, Arc<Phone<U::Link>>>>,
    stop: Arc<AtomicBool>,
}

/// The name the rest of the app uses for an interface: derived from where it
/// is plugged in, so two phones that call themselves the same stay apart.
pub fn phone_id(interface: &Interface) -> String {
    let digest = Sha256::digest(format!("{}\n{}", interface.instance, interface.location));
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("usb-{hex}")
}

/// A session let go while a phone still waits for approval ends that wait:
/// otherwise its interface stayed held, and a new search found no phone.
impl<U: Usb> Drop for Direct<U> {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl<U: Usb> Direct<U> {
    pub fn new(usb: U) -> Self {
        Self {
            usb: Arc::new(usb),
            phones: Mutex::new(HashMap::new()),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn alive(&self) -> bool {
        !self.stop.load(Ordering::SeqCst)
    }

    /// Ends every connection and closes every interface.
    pub fn shutdown(&self) -> bool {
        self.stop.store(true, Ordering::SeqCst);
        let phones: Vec<_> = match self.phones.lock() {
            Ok(mut phones) => phones.drain().map(|(_, phone)| phone).collect(),
            Err(_) => return false,
        };
        for phone in phones {
            if let Some(worker) = phone.worker.lock().ok().and_then(|mut w| w.take()) {
                let _ = worker.join();
            }
            if let Ok(mut state) = phone.state.lock() {
                *state = State::Unauthorized;
            }
        }
        true
    }

    /// `adb` command lines, as the app sends them to an ADB server.
    pub fn run(
        &self,
        args: &[String],
        local_base: &Path,
        cancel: &AtomicBool,
        timeout: Duration,
        observe: Option<Observe>,
    ) -> Result<Output, String> {
        if !self.alive() {
            return Err("adb_session_expired".into());
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match args.as_slice() {
            ["devices"] | ["devices", "-l"] => Ok(success(self.list()?.into_bytes())),
            ["-s", id, command @ ..] => {
                let phone = self
                    .phones
                    .lock()
                    .map_err(|_| "state_unavailable")?
                    .get(*id)
                    .cloned()
                    .ok_or("device_not_authorized")?;
                self.command(&phone, command, local_base, cancel, timeout, observe)
            }
            _ => Err("adb_protocol_failed".into()),
        }
    }

    /// Opens a newly listed interface and, if held, starts asking the phone
    /// for approval. Opened here, so a phone held elsewhere is never shown as
    /// waiting for approval; a driver setup other than the measured one is
    /// never opened.
    fn hold(&self, interface: Interface) -> Arc<Phone<U::Link>> {
        let opened = if interface.validated {
            self.usb.open(&interface)
        } else {
            Err(OpenError::NotExclusive)
        };
        let phone = Arc::new(Phone {
            interface,
            state: Mutex::new(match &opened {
                Ok(_) => State::Authorizing,
                Err(error) => State::Refused(*error),
            }),
            worker: Mutex::new(None),
        });
        if let Ok(link) = opened {
            let worker = self.authorize(phone.clone(), link);
            if let Ok(mut slot) = phone.worker.lock() {
                *slot = Some(worker);
            }
        }
        phone
    }

    /// Lists the interfaces now present, starts holding new ones, and lets go
    /// of those that are gone. Output in `adb devices -l` form.
    fn list(&self) -> Result<String, String> {
        let present = self.usb.interfaces()?;
        let mut phones = self.phones.lock().map_err(|_| "state_unavailable")?;
        let ids: Vec<String> = present.iter().map(phone_id).collect();
        phones.retain(|id, phone| {
            // A phone that went away, or that something else held, is opened
            // anew (a new key, a new question) the next time it is listed.
            let keep = ids.contains(id)
                && phone.state.lock().is_ok_and(|s| {
                    !matches!(*s, State::Refused(OpenError::Unavailable | OpenError::Busy))
                });
            if !keep {
                // Closing the interface happens when the connection drops.
                if let Ok(mut state) = phone.state.lock() {
                    *state = State::Unauthorized;
                }
            }
            keep
        });
        for (interface, id) in present.into_iter().zip(ids) {
            if let std::collections::hash_map::Entry::Vacant(entry) = phones.entry(id) {
                entry.insert(self.hold(interface));
            }
        }
        let mut text = String::from("List of devices attached\n");
        let mut sorted: Vec<_> = phones.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        for (id, phone) in sorted {
            let line = match &*phone.state.lock().map_err(|_| "state_unavailable")? {
                State::Authorizing => format!("{id} authorizing"),
                State::Unauthorized => format!("{id} unauthorized"),
                State::Ready(connection) => {
                    let label = |value: &Option<String>| {
                        value
                            .as_deref()
                            .unwrap_or("unknown")
                            .chars()
                            .map(|c| {
                                if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                                    c
                                } else {
                                    '_'
                                }
                            })
                            .collect::<String>()
                    };
                    let banner = &connection.banner;
                    format!(
                        "{id} device product:{} model:{} device:{}",
                        label(&banner.product),
                        label(&banner.model),
                        label(&banner.device)
                    )
                }
                // Held by something else: not listed, as an ADB server would
                // not see it either.
                State::Refused(OpenError::Busy | OpenError::Unavailable) => continue,
                State::Refused(OpenError::NotExclusive) => format!("{id} no exclusive access"),
            };
            text.push_str(&line);
            text.push('\n');
        }
        Ok(text)
    }

    /// Waits, on the held interface, for the person to allow USB debugging.
    fn authorize(&self, phone: Arc<Phone<U::Link>>, link: U::Link) -> JoinHandle<()> {
        let usb = self.usb.clone();
        let stop = self.stop.clone();
        std::thread::spawn(move || {
            let state = match usb.public_key() {
                Err(_) => State::Unauthorized,
                Ok(key) => match Connection::connect(link, &key, APPROVAL, &stop) {
                    // Proven again before anything is read from the phone.
                    Ok(connection) if usb.exclusive(&phone.interface) => {
                        State::Ready(Box::new(connection))
                    }
                    Ok(_) => State::Refused(OpenError::NotExclusive),
                    Err(_) => State::Unauthorized,
                },
            };
            if let Ok(mut slot) = phone.state.lock() {
                if matches!(*slot, State::Authorizing) && !stop.load(Ordering::SeqCst) {
                    *slot = state;
                }
            }
        })
    }

    fn command(
        &self,
        phone: &Phone<U::Link>,
        command: &[&str],
        local_base: &Path,
        cancel: &AtomicBool,
        timeout: Duration,
        observe: Option<Observe>,
    ) -> Result<Output, String> {
        let mut state = phone.state.lock().map_err(|_| "state_unavailable")?;
        let State::Ready(connection) = &mut *state else {
            return Err("device_not_authorized".into());
        };
        // Every service starts only while the interface is still provably
        // this session's alone.
        if !self.usb.exclusive(&phone.interface) {
            *state = State::Refused(OpenError::NotExclusive);
            return Err("android_usb_not_exclusive".into());
        }
        let result = match command {
            ["shell", words @ ..] if !words.is_empty() => {
                shell(connection, &words.join(" "), timeout, cancel, observe)
            }
            // Android before 7 has no zipped bug report: ADB prints the plain
            // one instead, and so does this session.
            ["bugreport", _] => shell(connection, "bugreport", timeout, cancel, observe),
            ["pull", remote, local] => pull(
                connection,
                remote,
                Path::new(local),
                local_base,
                timeout,
                cancel,
                observe,
            ),
            _ => return Err("adb_protocol_failed".into()),
        };
        match result {
            Ok(output) => Ok(output),
            // The caller stopped it (a copy over its budget, for instance).
            Err(Failure::Observer(error)) => Err(error),
            Err(Failure::Adb(error)) => {
                // A phone that went away or broke the protocol is not used
                // again; it is held anew once it is listed again.
                if matches!(error, Error::Io(_) | Error::Protocol(_) | Error::TimedOut) {
                    *state = State::Refused(OpenError::Unavailable);
                }
                Err(error.code().into())
            }
        }
    }
}

enum Failure {
    Adb(Error),
    Observer(String),
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Failure::Adb(error)
    }
}

fn success(stdout: Vec<u8>) -> Output {
    Output {
        code: Some(0),
        signal: None,
        stdout,
        stderr: Vec::new(),
    }
}

fn shell<L: Transport>(
    connection: &mut Connection<L>,
    command: &str,
    timeout: Duration,
    cancel: &AtomicBool,
    observe: Option<Observe>,
) -> Result<Output, Failure> {
    let last = std::cell::Cell::new(Instant::now());
    let stopped = std::cell::RefCell::new(None::<String>);
    let progress = |so_far: &[u8]| -> Result<(), Error> {
        if let Some(observe) = observe {
            if last.get().elapsed() >= OBSERVE_EVERY {
                last.set(Instant::now());
                if let Err(error) = observe(so_far) {
                    *stopped.borrow_mut() = Some(error);
                    return Err(Error::Cancelled);
                }
            }
        }
        Ok(())
    };
    let (stdout, status) = match connection.shell(command, MAX_OUTPUT, timeout, cancel, &progress) {
        Ok(done) => done,
        Err(error) => {
            return Err(match stopped.take() {
                Some(reason) => Failure::Observer(reason),
                None => error.into(),
            })
        }
    };
    if let Some(observe) = observe {
        observe(&stdout).map_err(Failure::Observer)?;
    }
    // Without shell v2 the phone gives no exit status, and ADB reports 0.
    Ok(Output {
        code: Some(status.unwrap_or(0)),
        ..success(stdout)
    })
}

fn pull<L: Transport>(
    connection: &mut Connection<L>,
    remote: &str,
    local: &Path,
    local_base: &Path,
    timeout: Duration,
    cancel: &AtomicBool,
    observe: Option<Observe>,
) -> Result<Output, Failure> {
    // Files go only where the app keeps its scan: inside its work folder.
    if !local.starts_with(local_base)
        || local
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(Failure::Observer("adb_protocol_failed".into()));
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(local)
        .map_err(|e| Failure::Adb(Error::Local(e.kind())))?;
    let last = std::cell::Cell::new(Instant::now());
    let stopped = std::cell::RefCell::new(None::<String>);
    let written = |_total: u64| -> Result<(), Error> {
        if let Some(observe) = observe {
            if last.get().elapsed() >= OBSERVE_EVERY {
                last.set(Instant::now());
                if let Err(error) = observe(&[]) {
                    *stopped.borrow_mut() = Some(error);
                    return Err(Error::Cancelled);
                }
            }
        }
        Ok(())
    };
    let pulled = connection.pull(remote, &mut file, timeout, cancel, &written);
    drop(file);
    if let Some(reason) = stopped.take() {
        return Err(Failure::Observer(reason));
    }
    match pulled {
        Ok(_) => {
            if let Some(observe) = observe {
                observe(&[]).map_err(Failure::Observer)?;
            }
            Ok(success(Vec::new()))
        }
        // The phone has no such file: a failed command, as for ADB.
        Err(Error::Refused) => {
            let _ = std::fs::remove_file(local);
            Ok(Output {
                code: Some(1),
                ..success(Vec::new())
            })
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::protocol::{tests::*, *};
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct FakeUsb {
        present: Mutex<Vec<Interface>>,
        script: Mutex<HashMap<String, Fake>>,
        exclusive: AtomicBool,
        busy: AtomicBool,
        opened: AtomicUsize,
    }
    impl FakeUsb {
        fn new(phones: &[(&str, &str)]) -> Self {
            let present: Vec<Interface> = phones
                .iter()
                .map(|(instance, location)| Interface {
                    instance: instance.to_string(),
                    location: location.to_string(),
                    path: format!("\\\\?\\{instance}"),
                    validated: true,
                })
                .collect();
            let script = present
                .iter()
                .map(|i| {
                    let mut fake = Fake::default();
                    authorized(&mut fake);
                    (i.path.clone(), fake)
                })
                .collect();
            Self {
                present: Mutex::new(present),
                script: Mutex::new(script),
                exclusive: AtomicBool::new(true),
                busy: AtomicBool::new(false),
                opened: AtomicUsize::new(0),
            }
        }
    }
    impl Usb for Arc<FakeUsb> {
        type Link = Fake;
        fn interfaces(&self) -> Result<Vec<Interface>, String> {
            Ok(self.present.lock().unwrap().clone())
        }
        fn open(&self, interface: &Interface) -> Result<Fake, OpenError> {
            if self.busy.load(Ordering::SeqCst) {
                return Err(OpenError::Busy);
            }
            if !self.exclusive.load(Ordering::SeqCst) {
                return Err(OpenError::NotExclusive);
            }
            self.opened.fetch_add(1, Ordering::SeqCst);
            self.script
                .lock()
                .unwrap()
                .remove(&interface.path)
                .ok_or(OpenError::Unavailable)
        }
        fn exclusive(&self, _: &Interface) -> bool {
            self.exclusive.load(Ordering::SeqCst)
        }
        fn public_key(&self) -> Result<String, String> {
            Ok("KEY enigm-scan".into())
        }
    }

    fn settle(direct: &Direct<Arc<FakeUsb>>) -> String {
        let work = std::env::temp_dir();
        let cancel = AtomicBool::new(false);
        let mut text = String::new();
        for _ in 0..100 {
            let out = direct
                .run(
                    &["devices".into(), "-l".into()],
                    &work,
                    &cancel,
                    Duration::from_secs(5),
                    None,
                )
                .unwrap();
            text = String::from_utf8(out.stdout).unwrap();
            if !text.contains("authorizing") {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        text
    }

    #[test]
    fn phones_are_named_by_where_they_are_plugged_in() {
        let usb = Arc::new(FakeUsb::new(&[
            ("USB\\VID_1&PID_2&MI_01\\6", "PCI(14)#USB(2)"),
            ("USB\\VID_1&PID_2&MI_01\\7", "PCI(14)#USB(3)"),
        ]));
        let direct = Direct::new(usb.clone());
        let text = settle(&direct);
        let lines: Vec<_> = text.lines().skip(1).collect();
        assert_eq!(lines.len(), 2, "{text}");
        // Same banner on both, different names.
        assert!(lines
            .iter()
            .all(|l| l.ends_with("device product:Spacewar model:A065 device:Spacewar")));
        assert_ne!(lines[0].split(' ').next(), lines[1].split(' ').next());
        let id = lines[0].split(' ').next().unwrap();
        assert!(id.starts_with("usb-") && id.len() == 20);
        assert_eq!(usb.opened.load(Ordering::SeqCst), 2);
        // Listing again does not open again.
        settle(&direct);
        assert_eq!(usb.opened.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn an_interface_held_elsewhere_or_shared_is_never_used() {
        let usb = Arc::new(FakeUsb::new(&[("A", "L1")]));
        usb.busy.store(true, Ordering::SeqCst);
        let text = settle(&Direct::new(usb.clone()));
        assert_eq!(text, "List of devices attached\n");
        let usb = Arc::new(FakeUsb::new(&[("A", "L1")]));
        usb.exclusive.store(false, Ordering::SeqCst);
        let text = settle(&Direct::new(usb.clone()));
        assert!(text.ends_with(" no exclusive access\n"), "{text}");
    }

    #[test]
    fn a_declined_phone_stays_unauthorized_without_asking_again() {
        let usb = Arc::new(FakeUsb::new(&[("A", "L1")]));
        let mut declined = Fake::default();
        declined.push(AUTH, AUTH_TOKEN, 0, &[7u8; 20]);
        declined.push(AUTH, AUTH_TOKEN, 0, &[8u8; 20]);
        usb.script
            .lock()
            .unwrap()
            .insert("\\\\?\\A".into(), declined);
        let direct = Direct::new(usb.clone());
        assert!(settle(&direct).ends_with(" unauthorized\n"));
        settle(&direct);
        assert_eq!(usb.opened.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_session_let_go_while_a_phone_waits_for_approval_frees_it() {
        let usb = Arc::new(FakeUsb::new(&[("A", "L1")]));
        let mut waiting = Fake::default();
        waiting.push(AUTH, AUTH_TOKEN, 0, &[7u8; 20]);
        usb.script
            .lock()
            .unwrap()
            .insert("\\\\?\\A".into(), waiting);
        let direct = Direct::new(usb.clone());
        direct
            .run(
                &["devices".into()],
                &std::env::temp_dir(),
                &AtomicBool::new(false),
                Duration::from_secs(5),
                None,
            )
            .unwrap();
        drop(direct);
        // Nothing of the session, nor the thread that asked, holds it.
        assert_eq!(Arc::strong_count(&usb), 1);
    }

    #[test]
    fn commands_run_on_the_held_phone_and_check_exclusivity_first() {
        let usb = Arc::new(FakeUsb::new(&[("A", "L1")]));
        let direct = Direct::new(usb.clone());
        let text = settle(&direct);
        let id = text
            .lines()
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .to_string();
        let work = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        // Unknown phone, unknown command.
        let run = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            direct.run(&args, work.path(), &cancel, Duration::from_secs(1), None)
        };
        assert_eq!(
            run(&["-s", "usb-0000000000000000", "shell", "id"])
                .err()
                .unwrap(),
            "device_not_authorized"
        );
        assert_eq!(
            run(&["-s", &id, "install", "x.apk"]).err().unwrap(),
            "adb_protocol_failed"
        );
        assert_eq!(
            run(&["forward", "tcp:1", "tcp:2"]).err().unwrap(),
            "adb_protocol_failed"
        );
        // Pulls land only inside the work folder.
        let outside = std::env::temp_dir().join("enigm-direct-outside");
        assert_eq!(
            run(&["-s", &id, "pull", "/sdcard/x", outside.to_str().unwrap()])
                .err()
                .unwrap(),
            "adb_protocol_failed"
        );
        assert!(!outside.exists());
        // Once exclusivity cannot be proven, nothing more runs on that phone.
        usb.exclusive.store(false, Ordering::SeqCst);
        assert_eq!(
            run(&["-s", &id, "shell", "id"]).err().unwrap(),
            "android_usb_not_exclusive"
        );
        assert!(settle(&direct).ends_with(" no exclusive access\n"));
    }

    #[test]
    fn a_phone_on_another_driver_is_never_opened() {
        let usb = Arc::new(FakeUsb::new(&[("A", "L1")]));
        usb.present.lock().unwrap()[0].validated = false;
        let direct = Direct::new(usb.clone());
        assert!(settle(&direct).ends_with(" no exclusive access\n"));
        assert_eq!(usb.opened.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_local_write_failure_keeps_the_phone() {
        let usb = Arc::new(FakeUsb::new(&[("A", "L1")]));
        let direct = Direct::new(usb.clone());
        let text = settle(&direct);
        let id = text
            .lines()
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .to_string();
        let work = tempfile::tempdir().unwrap();
        let taken = work.path().join("taken");
        std::fs::write(&taken, b"").unwrap();
        let args: Vec<String> = ["-s", &id, "pull", "/sdcard/x", taken.to_str().unwrap()]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let error = direct
            .run(
                &args,
                work.path(),
                &AtomicBool::new(false),
                Duration::from_secs(1),
                None,
            )
            .err()
            .unwrap();
        assert_eq!(error, "acquisition_failed");
        // Not "disconnected": the phone stays held and listed, not asked again.
        assert!(settle(&direct).ends_with(" device product:Spacewar model:A065 device:Spacewar\n"));
        assert_eq!(usb.opened.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_phone_that_is_unplugged_is_let_go() {
        let usb = Arc::new(FakeUsb::new(&[("A", "L1")]));
        let direct = Direct::new(usb.clone());
        assert_eq!(settle(&direct).lines().count(), 2);
        usb.present.lock().unwrap().clear();
        assert_eq!(settle(&direct), "List of devices attached\n");
    }

    #[test]
    fn shutdown_ends_the_session() {
        let usb = Arc::new(FakeUsb::new(&[("A", "L1")]));
        let direct = Direct::new(usb);
        settle(&direct);
        assert!(direct.shutdown());
        assert!(!direct.alive());
        let err = direct
            .run(
                &["devices".into()],
                &std::env::temp_dir(),
                &AtomicBool::new(false),
                Duration::from_secs(1),
                None,
            )
            .err()
            .unwrap();
        assert_eq!(err, "adb_session_expired");
    }
}
