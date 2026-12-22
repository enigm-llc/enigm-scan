//! ADB's transport protocol, spoken by the app itself over a USB interface it
//! holds (no ADB server, nothing listening). Every message is checked and
//! bounded, one service runs at a time, and the only connection accepted is
//! the one a phone without this key expects: its token, this public key, then
//! the phone's CNXN once the person allows USB debugging.
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub const CNXN: u32 = 0x4e58_4e43;
pub const AUTH: u32 = 0x4854_5541;
pub const OPEN: u32 = 0x4e45_504f;
pub const OKAY: u32 = 0x5941_4b4f;
pub const CLSE: u32 = 0x4553_4c43;
pub const WRTE: u32 = 0x4554_5257;
/// Protocol version this side speaks (checksums optional from this version).
pub const VERSION: u32 = 0x0100_0001;
/// Largest payload this side accepts or sends.
pub const MAX_PAYLOAD: u32 = 1024 * 1024;
pub const AUTH_TOKEN: u32 = 1;
pub const AUTH_RSAPUBLICKEY: u32 = 3;
const HEADER: usize = 24;
/// Time a single read waits before checking for cancellation.
const POLL: Duration = Duration::from_millis(500);
/// Largest sync DATA chunk accepted (ADB sends at most 64 KiB).
const SYNC_DATA_MAX: usize = 1024 * 1024;
/// Longest remote path accepted for a pull.
const SYNC_PATH_MAX: usize = 1024;
/// Messages for streams this side does not have that are set aside before
/// the phone counts as broken. A phone still closing the streams of an
/// earlier connection on the same USB link sends some, as ADB expects.
const STRAY_MAX: usize = 65_536;
/// Longest wait for the phone to answer opening a stream or a write. ADB
/// itself waits without limit; the command's own time limit also applies.
const REPLY_WAIT: Duration = Duration::from_secs(300);

/// A USB bulk interface: one call per transfer.
pub trait Transport {
    fn send(&mut self, data: &[u8]) -> io::Result<()>;
    /// One transfer of at most `buffer.len()` bytes; `TimedOut` when none
    /// arrives within `timeout`.
    fn receive(&mut self, buffer: &mut [u8], timeout: Duration) -> io::Result<usize>;
}

/// How much to ask of a USB pipe for `needed` bytes: whole packets, at most
/// `most`. A transfer ends when it is full or with a short packet, and adbd
/// sends no empty one after data that fills its last packet: asking for more
/// than is coming would wait for the phone's next message, while the phone
/// waits for the answer to this one.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn transfer_size(needed: usize, packet: usize, most: usize) -> usize {
    let packet = packet.max(1);
    needed
        .max(1)
        .div_ceil(packet)
        .saturating_mul(packet)
        .min(most)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The person declined, did not answer in time, or the phone asked again.
    NotAuthorized,
    /// The phone did not follow the expected sequence.
    Protocol(&'static str),
    /// The phone refused to open a service.
    Refused,
    /// A transfer went over its budget or a reply was too long.
    TooLarge,
    Cancelled,
    TimedOut,
    /// The link to the phone failed.
    Io(io::ErrorKind),
    /// Writing on this computer failed (a full disk, for instance); the
    /// phone is not at fault.
    Local(io::ErrorKind),
}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut => Error::TimedOut,
            kind => Error::Io(kind),
        }
    }
}
impl Error {
    /// The message code the rest of the app uses for this failure.
    pub fn code(&self) -> &'static str {
        match self {
            Error::NotAuthorized => "device_not_authorized",
            Error::Protocol(_) | Error::Refused => "adb_protocol_failed",
            Error::TooLarge => "transfer_too_large",
            Error::Cancelled => "cancelled",
            Error::TimedOut => "adb_timeout",
            Error::Io(_) => "device_disconnected",
            Error::Local(io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded) => {
                "insufficient_disk_space"
            }
            Error::Local(_) => "acquisition_failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub command: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub payload: Vec<u8>,
}

/// What the phone says about itself in its CNXN (a label only: the phone is
/// identified by the USB interface the app holds, never by this text).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Banner {
    pub model: Option<String>,
    pub product: Option<String>,
    pub device: Option<String>,
    pub features: Vec<String>,
}
impl Banner {
    fn parse(payload: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(payload.strip_suffix(&[0]).unwrap_or(payload))
            .map_err(|_| Error::Protocol("banner"))?;
        let properties = text
            .strip_prefix("device::")
            .ok_or(Error::Protocol("banner"))?;
        let mut banner = Banner::default();
        for pair in properties.split(';') {
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            let value = value.chars().take(128).collect::<String>();
            match key {
                "ro.product.model" => banner.model = Some(value),
                "ro.product.name" => banner.product = Some(value),
                "ro.product.device" => banner.device = Some(value),
                "features" => {
                    banner.features = value.split(',').take(64).map(String::from).collect()
                }
                _ => {}
            }
        }
        Ok(banner)
    }
    pub fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }
}

pub struct Connection<T: Transport> {
    transport: T,
    max_payload: usize,
    next_local: u32,
    pub banner: Banner,
}

fn encode(message: &Message) -> [u8; HEADER] {
    let checksum = message
        .payload
        .iter()
        .fold(0u32, |sum, byte| sum.wrapping_add(*byte as u32));
    let mut header = [0u8; HEADER];
    for (index, value) in [
        message.command,
        message.arg0,
        message.arg1,
        message.payload.len() as u32,
        checksum,
        message.command ^ 0xffff_ffff,
    ]
    .into_iter()
    .enumerate()
    {
        header[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    header
}

fn send<T: Transport>(transport: &mut T, message: &Message) -> Result<(), Error> {
    transport.send(&encode(message))?;
    if !message.payload.is_empty() {
        transport.send(&message.payload)?;
    }
    Ok(())
}

/// Fills `buffer` from as many transfers as needed, until `deadline`.
fn fill<T: Transport>(
    transport: &mut T,
    buffer: &mut [u8],
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(), Error> {
    let mut filled = 0;
    while filled < buffer.len() {
        if cancel.load(Ordering::SeqCst) {
            return Err(Error::Cancelled);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Error::TimedOut);
        }
        match transport.receive(&mut buffer[filled..], left.min(POLL)) {
            Ok(0) => {}
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Adds `data` to `out` up to `limit` bytes in all.
fn keep(out: &mut Vec<u8>, data: &[u8], limit: usize) {
    let room = limit.saturating_sub(out.len());
    out.extend_from_slice(&data[..data.len().min(room)]);
}

fn receive<T: Transport>(
    transport: &mut T,
    max_payload: usize,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<Message, Error> {
    let mut header = [0u8; HEADER];
    fill(transport, &mut header, deadline, cancel)?;
    let word = |index: usize| {
        u32::from_le_bytes([
            header[index * 4],
            header[index * 4 + 1],
            header[index * 4 + 2],
            header[index * 4 + 3],
        ])
    };
    let (command, arg0, arg1, length, checksum, magic) = (
        word(0),
        word(1),
        word(2),
        word(3) as usize,
        word(4),
        word(5),
    );
    if magic != command ^ 0xffff_ffff {
        return Err(Error::Protocol("magic"));
    }
    if ![CNXN, AUTH, OPEN, OKAY, CLSE, WRTE].contains(&command) {
        return Err(Error::Protocol("command"));
    }
    if length > max_payload {
        return Err(Error::TooLarge);
    }
    let mut payload = vec![0u8; length];
    fill(transport, &mut payload, deadline, cancel)?;
    if checksum != 0
        && payload
            .iter()
            .fold(0u32, |sum, byte| sum.wrapping_add(*byte as u32))
            != checksum
    {
        return Err(Error::Protocol("checksum"));
    }
    Ok(Message {
        command,
        arg0,
        arg1,
        payload,
    })
}

/// The next AUTH or CNXN, setting aside what the phone sends as it closes
/// the streams of an earlier connection.
fn receive_handshake<T: Transport>(
    transport: &mut T,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<Message, Error> {
    for _ in 0..=STRAY_MAX {
        let message = receive(transport, MAX_PAYLOAD as usize, deadline, cancel)?;
        if matches!(message.command, AUTH | CNXN) {
            return Ok(message);
        }
    }
    Err(Error::Protocol("stray messages"))
}

impl<T: Transport> Connection<T> {
    /// Connects with this public key (ADB text form). The phone must send its
    /// token, receive the key, and accept it within `wait` (the time given to
    /// the person to allow USB debugging); any other sequence fails.
    pub fn connect(
        mut transport: T,
        public_key: &str,
        wait: Duration,
        cancel: &AtomicBool,
    ) -> Result<Self, Error> {
        send(
            &mut transport,
            &Message {
                command: CNXN,
                arg0: VERSION,
                arg1: MAX_PAYLOAD,
                payload: b"host::\0".to_vec(),
            },
        )?;
        let first = Instant::now() + Duration::from_secs(60);
        let token = receive_handshake(&mut transport, first, cancel)?;
        if token.command != AUTH || token.arg0 != AUTH_TOKEN || token.payload.len() != 20 {
            return Err(Error::Protocol("expected the phone's token"));
        }
        let mut key = public_key.as_bytes().to_vec();
        if key.len() >= 4096 || key.contains(&0) {
            return Err(Error::Protocol("key"));
        }
        key.push(0);
        send(
            &mut transport,
            &Message {
                command: AUTH,
                arg0: AUTH_RSAPUBLICKEY,
                arg1: 0,
                payload: key,
            },
        )?;
        let deadline = Instant::now() + wait;
        let answer = match receive_handshake(&mut transport, deadline, cancel) {
            Err(Error::TimedOut) => return Err(Error::NotAuthorized),
            other => other?,
        };
        match answer.command {
            CNXN => {
                let max_payload = (answer.arg1.min(MAX_PAYLOAD)) as usize;
                if max_payload < 4096 {
                    return Err(Error::Protocol("payload size"));
                }
                // Stream ids start where the phone's random token says, so a
                // late message for a stream of an earlier connection is never
                // taken for one of this connection.
                let start = u32::from_le_bytes([
                    token.payload[0],
                    token.payload[1],
                    token.payload[2],
                    token.payload[3],
                ]);
                Ok(Self {
                    transport,
                    max_payload,
                    next_local: (start & 0x7fff_ffff).max(1),
                    banner: Banner::parse(&answer.payload)?,
                })
            }
            AUTH => Err(Error::NotAuthorized),
            _ => Err(Error::Protocol("expected CNXN")),
        }
    }

    /// The next message for stream `local` (from `remote` once known). A
    /// message for any other stream is set aside; a write to one is answered
    /// by closing it, so the phone does not wait for an acknowledgement.
    fn next(
        &mut self,
        local: u32,
        remote: Option<u32>,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<Message, Error> {
        for _ in 0..=STRAY_MAX {
            let message = receive(&mut self.transport, self.max_payload, deadline, cancel)?;
            if message.arg1 == local && remote.is_none_or(|remote| message.arg0 == remote) {
                return Ok(message);
            }
            if message.command == WRTE {
                send(
                    &mut self.transport,
                    &Message {
                        command: CLSE,
                        arg0: 0,
                        arg1: message.arg0,
                        payload: Vec::new(),
                    },
                )?;
            }
        }
        Err(Error::Protocol("stray messages"))
    }

    fn open(&mut self, service: &str, cancel: &AtomicBool) -> Result<(u32, u32), Error> {
        // As ADB: a service name, command included, fits one message.
        if service.len() >= self.max_payload {
            return Err(Error::TooLarge);
        }
        if service.contains('\0') {
            return Err(Error::Refused);
        }
        let local = self.next_local;
        self.next_local = self.next_local.wrapping_add(1).max(1);
        let mut payload = service.as_bytes().to_vec();
        payload.push(0);
        send(
            &mut self.transport,
            &Message {
                command: OPEN,
                arg0: local,
                arg1: 0,
                payload,
            },
        )?;
        let deadline = Instant::now() + REPLY_WAIT;
        let reply = self.next(local, None, deadline, cancel)?;
        match (reply.command, reply.arg0) {
            (OKAY, remote) if remote != 0 => Ok((local, remote)),
            (CLSE, _) => Err(Error::Refused),
            _ => Err(Error::Protocol("expected OKAY")),
        }
    }

    /// Runs `service` and calls `chunk` with each piece of its output, until
    /// the phone closes it or `deadline`. `chunk` may stop it with an error.
    fn stream(
        &mut self,
        service: &str,
        deadline: Instant,
        cancel: &AtomicBool,
        chunk: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let (local, remote) = self.open(service, cancel)?;
        let result = self.read_stream(local, remote, deadline, cancel, chunk);
        if result.is_err() {
            let _ = self.close(local, remote);
        }
        result
    }

    fn read_stream(
        &mut self,
        local: u32,
        remote: u32,
        deadline: Instant,
        cancel: &AtomicBool,
        chunk: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        loop {
            let message = self.next(local, Some(remote), deadline, cancel)?;
            match message.command {
                WRTE => {
                    chunk(&message.payload)?;
                    send(
                        &mut self.transport,
                        &Message {
                            command: OKAY,
                            arg0: local,
                            arg1: remote,
                            payload: Vec::new(),
                        },
                    )?;
                }
                CLSE => {
                    return self.close(local, remote);
                }
                // A late acknowledgement of something this side wrote.
                OKAY => {}
                _ => return Err(Error::Protocol("unexpected in stream")),
            }
        }
    }

    fn close(&mut self, local: u32, remote: u32) -> Result<(), Error> {
        send(
            &mut self.transport,
            &Message {
                command: CLSE,
                arg0: local,
                arg1: remote,
                payload: Vec::new(),
            },
        )
    }

    fn write(
        &mut self,
        local: u32,
        remote: u32,
        data: &[u8],
        cancel: &AtomicBool,
    ) -> Result<(), Error> {
        for piece in data.chunks(self.max_payload) {
            send(
                &mut self.transport,
                &Message {
                    command: WRTE,
                    arg0: local,
                    arg1: remote,
                    payload: piece.to_vec(),
                },
            )?;
            let deadline = Instant::now() + REPLY_WAIT;
            let reply = self.next(local, Some(remote), deadline, cancel)?;
            if reply.command != OKAY {
                return Err(Error::Protocol("expected OKAY after WRTE"));
            }
        }
        Ok(())
    }

    /// Runs a shell command: its standard output (the first `limit` bytes,
    /// the rest read and dropped, as the app keeps a program's output;
    /// `progress` called with the output so far) and exit status where the
    /// phone reports one (shell v2).
    pub fn shell(
        &mut self,
        command: &str,
        limit: usize,
        timeout: Duration,
        cancel: &AtomicBool,
        progress: &dyn Fn(&[u8]) -> Result<(), Error>,
    ) -> Result<(Vec<u8>, Option<i32>), Error> {
        let deadline = Instant::now() + timeout;
        let mut stdout = Vec::new();
        let mut status = None;
        if self.banner.has("shell_v2") {
            let mut pending = Vec::new();
            self.stream(
                &format!("shell,v2,raw:{command}"),
                deadline,
                cancel,
                &mut |data| {
                    pending.extend_from_slice(data);
                    if pending.len() > limit + 64 * 1024 {
                        return Err(Error::TooLarge);
                    }
                    while pending.len() >= 5 {
                        let length =
                            u32::from_le_bytes([pending[1], pending[2], pending[3], pending[4]])
                                as usize;
                        if length > limit + 64 * 1024 {
                            return Err(Error::TooLarge);
                        }
                        if pending.len() < 5 + length {
                            break;
                        }
                        let body: Vec<u8> = pending[5..5 + length].to_vec();
                        match pending[0] {
                            1 => {
                                keep(&mut stdout, &body, limit);
                                progress(&stdout)?;
                            }
                            3 if body.len() == 1 => status = Some(body[0] as i32),
                            // Standard error and window size are not used.
                            _ => {}
                        }
                        pending.drain(..5 + length);
                    }
                    Ok(())
                },
            )?;
        } else {
            self.stream(&format!("shell:{command}"), deadline, cancel, &mut |data| {
                keep(&mut stdout, data, limit);
                progress(&stdout)
            })?;
        }
        Ok((stdout, status))
    }

    /// Copies one file from the phone into `out`, calling `written` with the
    /// bytes received so far; `written` may stop the copy with an error.
    pub fn pull(
        &mut self,
        remote_path: &str,
        out: &mut dyn io::Write,
        timeout: Duration,
        cancel: &AtomicBool,
        written: &dyn Fn(u64) -> Result<(), Error>,
    ) -> Result<u64, Error> {
        if remote_path.is_empty() || remote_path.len() > SYNC_PATH_MAX {
            return Err(Error::Protocol("path"));
        }
        let deadline = Instant::now() + timeout;
        let (local, remote) = self.open("sync:", cancel)?;
        let mut request = b"RECV".to_vec();
        request.extend_from_slice(&(remote_path.len() as u32).to_le_bytes());
        request.extend_from_slice(remote_path.as_bytes());
        let result = (|| {
            self.write(local, remote, &request, cancel)?;
            let mut pending: Vec<u8> = Vec::new();
            let mut total = 0u64;
            let mut done = false;
            while !done {
                let message = self.next(local, Some(remote), deadline, cancel)?;
                match message.command {
                    WRTE => {
                        pending.extend_from_slice(&message.payload);
                        send(
                            &mut self.transport,
                            &Message {
                                command: OKAY,
                                arg0: local,
                                arg1: remote,
                                payload: Vec::new(),
                            },
                        )?;
                    }
                    CLSE => return Err(Error::Protocol("closed during pull")),
                    OKAY => continue,
                    _ => return Err(Error::Protocol("unexpected in sync")),
                }
                while pending.len() >= 8 {
                    let id = &pending[..4];
                    let length =
                        u32::from_le_bytes([pending[4], pending[5], pending[6], pending[7]])
                            as usize;
                    match id {
                        b"DATA" => {
                            if length > SYNC_DATA_MAX {
                                return Err(Error::TooLarge);
                            }
                            if pending.len() < 8 + length {
                                break;
                            }
                            out.write_all(&pending[8..8 + length])
                                .map_err(|e| Error::Local(e.kind()))?;
                            total += length as u64;
                            written(total)?;
                            pending.drain(..8 + length);
                        }
                        b"DONE" => {
                            pending.drain(..8);
                            done = true;
                            break;
                        }
                        b"FAIL" => return Err(Error::Refused),
                        _ => return Err(Error::Protocol("sync id")),
                    }
                }
            }
            let mut quit = b"QUIT".to_vec();
            quit.extend_from_slice(&0u32.to_le_bytes());
            self.write(local, remote, &quit, cancel)?;
            Ok(total)
        })();
        let _ = self.close(local, remote);
        result
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// A scripted phone: answers come from a queue, sent messages are kept.
    #[derive(Default)]
    pub struct Fake {
        pub incoming: VecDeque<Vec<u8>>,
        pub sent: Vec<Message>,
        partial: Option<[u8; HEADER]>,
    }
    impl Fake {
        pub fn push(&mut self, command: u32, arg0: u32, arg1: u32, payload: &[u8]) {
            let message = Message {
                command,
                arg0,
                arg1,
                payload: payload.to_vec(),
            };
            self.incoming.push_back(encode(&message).to_vec());
            if !payload.is_empty() {
                self.incoming.push_back(payload.to_vec());
            }
        }
    }
    impl Transport for Fake {
        fn send(&mut self, data: &[u8]) -> io::Result<()> {
            match self.partial.take() {
                None if data.len() == HEADER => {
                    let header: [u8; HEADER] = data.try_into().unwrap();
                    let length = u32::from_le_bytes(header[12..16].try_into().unwrap());
                    if length == 0 {
                        self.sent.push(decode(&header, &[]));
                    } else {
                        self.partial = Some(header);
                    }
                }
                Some(header) => self.sent.push(decode(&header, data)),
                None => panic!("payload without a header"),
            }
            Ok(())
        }
        fn receive(&mut self, buffer: &mut [u8], _timeout: Duration) -> io::Result<usize> {
            let Some(mut next) = self.incoming.pop_front() else {
                return Err(io::ErrorKind::TimedOut.into());
            };
            let count = next.len().min(buffer.len());
            buffer[..count].copy_from_slice(&next[..count]);
            if count < next.len() {
                self.incoming.push_front(next.split_off(count));
            }
            Ok(count)
        }
    }
    fn decode(header: &[u8; HEADER], payload: &[u8]) -> Message {
        let word = |i: usize| u32::from_le_bytes(header[i * 4..i * 4 + 4].try_into().unwrap());
        Message {
            command: word(0),
            arg0: word(1),
            arg1: word(2),
            payload: payload.to_vec(),
        }
    }

    pub const BANNER: &[u8] =
        b"device::ro.product.name=Spacewar;ro.product.model=A065;ro.product.device=Spacewar;features=shell_v2,cmd\0";

    /// A phone's token whose first word starts this side's stream ids at 1.
    pub const TOKEN: [u8; 20] = [1, 0, 0, 0, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7];

    pub fn authorized(fake: &mut Fake) {
        fake.push(AUTH, AUTH_TOKEN, 0, &TOKEN);
        fake.push(CNXN, VERSION, MAX_PAYLOAD, BANNER);
    }

    fn connected(mut fake: Fake) -> Connection<Fake> {
        authorized(&mut fake);
        Connection::connect(
            fake,
            "KEY label",
            Duration::from_secs(1),
            &AtomicBool::new(false),
        )
        .unwrap()
    }

    #[test]
    fn a_transfer_never_asks_for_more_packets_than_are_coming() {
        const MOST: usize = 1024 * 1024;
        // A message's header, then payloads around the packet size.
        assert_eq!(transfer_size(24, 512, MOST), 512);
        assert_eq!(transfer_size(511, 512, MOST), 512);
        assert_eq!(transfer_size(512, 512, MOST), 512);
        assert_eq!(transfer_size(513, 512, MOST), 1024);
        assert_eq!(transfer_size(4096, 1024, MOST), 4096);
        assert_eq!(transfer_size(MOST, 512, MOST), MOST);
        assert_eq!(transfer_size(2 * MOST, 512, MOST), MOST);
    }
    #[test]
    fn connects_only_through_token_key_and_cnxn() {
        let connection = connected(Fake::default());
        let sent = &connection.transport.sent;
        assert_eq!(sent[0].command, CNXN);
        assert_eq!(sent[0].payload, b"host::\0");
        assert_eq!((sent[1].command, sent[1].arg0), (AUTH, AUTH_RSAPUBLICKEY));
        assert_eq!(sent[1].payload, b"KEY label\0");
        assert_eq!(connection.banner.model.as_deref(), Some("A065"));
        assert!(connection.banner.has("shell_v2"));
    }

    #[test]
    fn a_phone_that_skips_authorization_is_refused() {
        let mut fake = Fake::default();
        fake.push(CNXN, VERSION, MAX_PAYLOAD, BANNER);
        let result =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false));
        assert!(matches!(result, Err(Error::Protocol(_))));
    }

    #[test]
    fn decline_or_silence_is_not_authorized() {
        // Asked again after the key: the person declined.
        let mut fake = Fake::default();
        fake.push(AUTH, AUTH_TOKEN, 0, &TOKEN);
        fake.push(AUTH, AUTH_TOKEN, 0, &[8u8; 20]);
        let result =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false));
        assert!(matches!(result, Err(Error::NotAuthorized)));
        // No answer in time.
        let mut fake = Fake::default();
        fake.push(AUTH, AUTH_TOKEN, 0, &TOKEN);
        let result = Connection::connect(
            fake,
            "K",
            Duration::from_millis(50),
            &AtomicBool::new(false),
        );
        assert!(matches!(result, Err(Error::NotAuthorized)));
    }

    #[test]
    fn broken_messages_end_the_connection() {
        let mut fake = Fake::default();
        let mut header = encode(&Message {
            command: AUTH,
            arg0: AUTH_TOKEN,
            arg1: 0,
            payload: vec![7; 20],
        });
        header[20] ^= 1; // magic
        fake.incoming.push_back(header.to_vec());
        let result =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false));
        assert_eq!(result.err(), Some(Error::Protocol("magic")));

        let mut fake = Fake::default();
        let mut header = encode(&Message {
            command: AUTH,
            arg0: AUTH_TOKEN,
            arg1: 0,
            payload: vec![7; 20],
        });
        header[12..16].copy_from_slice(&(MAX_PAYLOAD + 1).to_le_bytes());
        fake.incoming.push_back(header.to_vec());
        let result =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false));
        assert_eq!(result.err(), Some(Error::TooLarge));

        let mut fake = Fake::default();
        let message = Message {
            command: AUTH,
            arg0: AUTH_TOKEN,
            arg1: 0,
            payload: vec![7; 20],
        };
        fake.incoming.push_back(encode(&message).to_vec());
        fake.incoming.push_back(vec![9; 20]); // checksum no longer matches
        let result =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false));
        assert_eq!(result.err(), Some(Error::Protocol("checksum")));
    }

    fn shell_packet(id: u8, data: &[u8]) -> Vec<u8> {
        let mut packet = vec![id];
        packet.extend_from_slice(&(data.len() as u32).to_le_bytes());
        packet.extend_from_slice(data);
        packet
    }

    #[test]
    fn what_an_earlier_connection_left_is_set_aside() {
        let mut fake = Fake::default();
        // The phone closes the streams of the connection before this one.
        fake.push(CLSE, 704, 1, &[]);
        fake.push(OKAY, 705, 2, &[]);
        let mut token = TOKEN;
        token[..4].copy_from_slice(&40u32.to_le_bytes());
        fake.push(AUTH, AUTH_TOKEN, 0, &token);
        fake.push(CNXN, VERSION, MAX_PAYLOAD, BANNER);
        // During the command: a late write for an old stream, then its own.
        fake.push(OKAY, 9, 40, &[]);
        fake.push(WRTE, 704, 1, b"old");
        fake.push(WRTE, 9, 40, &shell_packet(1, b"A059\n"));
        fake.push(CLSE, 9, 40, &[]);
        let mut connection =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false))
                .unwrap();
        let (stdout, _) = connection
            .shell(
                "getprop ro.product.model",
                1 << 20,
                Duration::from_secs(5),
                &AtomicBool::new(false),
                &|_| Ok(()),
            )
            .unwrap();
        assert_eq!(stdout, b"A059\n");
        let sent = &connection.transport.sent;
        assert_eq!((sent[2].command, sent[2].arg0), (OPEN, 40));
        // The old stream's write is answered by closing it.
        assert!(sent
            .iter()
            .any(|m| (m.command, m.arg0, m.arg1) == (CLSE, 0, 704)));
    }

    #[test]
    fn a_long_command_is_sent_whole_and_one_too_long_is_refused_here() {
        let mut fake = Fake::default();
        authorized(&mut fake);
        fake.push(OKAY, 9, 1, &[]);
        fake.push(WRTE, 9, 1, &shell_packet(3, &[0]));
        fake.push(CLSE, 9, 1, &[]);
        let mut connection =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false))
                .unwrap();
        // Hashing 40 apps at once takes a command of about 8 KB.
        let long = format!("sha256sum {}", "'/data/app/x/base.apk' ".repeat(400));
        let quiet = |_: &[u8]| Ok(());
        let cancel = AtomicBool::new(false);
        let (_, status) = connection
            .shell(&long, 1 << 20, Duration::from_secs(5), &cancel, &quiet)
            .unwrap();
        assert_eq!(status, Some(0));
        let open = &connection.transport.sent[2];
        assert_eq!(open.payload.len(), "shell,v2,raw:".len() + long.len() + 1);
        let huge = "x".repeat(MAX_PAYLOAD as usize);
        let result = connection.shell(&huge, 1 << 20, Duration::from_secs(5), &cancel, &quiet);
        assert_eq!(result.err(), Some(Error::TooLarge));
        // Nothing was sent for it.
        assert_eq!(connection.transport.sent.len(), 5);
    }

    #[test]
    fn a_phone_that_only_sends_stray_messages_is_broken() {
        let mut fake = Fake::default();
        for _ in 0..=STRAY_MAX {
            fake.push(CLSE, 704, 1, &[]);
        }
        let result =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false));
        assert_eq!(result.err(), Some(Error::Protocol("stray messages")));
    }

    #[test]
    fn shell_v2_returns_output_and_status() {
        let mut fake = Fake::default();
        authorized(&mut fake);
        fake.push(OKAY, 9, 1, &[]);
        let mut out = shell_packet(1, b"progress:50/100\n");
        out.extend(shell_packet(2, b"ignored"));
        fake.push(WRTE, 9, 1, &out[..7]); // split across two writes
        fake.push(WRTE, 9, 1, &out[7..]);
        fake.push(WRTE, 9, 1, &shell_packet(1, b"OK:/data/bugreport.zip\n"));
        fake.push(WRTE, 9, 1, &shell_packet(3, &[0]));
        fake.push(CLSE, 9, 1, &[]);
        let mut connection =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false))
                .unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let (stdout, status) = connection
            .shell(
                "bugreportz -p",
                1 << 20,
                Duration::from_secs(5),
                &AtomicBool::new(false),
                &|so_far| {
                    seen.borrow_mut().push(so_far.len());
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(stdout, b"progress:50/100\nOK:/data/bugreport.zip\n");
        assert_eq!(status, Some(0));
        assert_eq!(seen.into_inner(), vec![16, 39]);
        let open = &connection.transport.sent[2];
        assert_eq!(
            (open.command, open.payload.as_slice()),
            (OPEN, &b"shell,v2,raw:bugreportz -p\0"[..])
        );
    }

    #[test]
    fn output_over_the_limit_is_cut_there() {
        let mut fake = Fake::default();
        authorized(&mut fake);
        fake.push(OKAY, 9, 1, &[]);
        fake.push(WRTE, 9, 1, &shell_packet(1, &[b'x'; 100]));
        fake.push(WRTE, 9, 1, &shell_packet(1, &[b'y'; 100]));
        fake.push(WRTE, 9, 1, &shell_packet(3, &[0]));
        fake.push(CLSE, 9, 1, &[]);
        let mut connection =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false))
                .unwrap();
        let result = connection.shell(
            "cat",
            10,
            Duration::from_secs(5),
            &AtomicBool::new(false),
            &|_| Ok(()),
        );
        assert_eq!(result.unwrap(), (vec![b'x'; 10], Some(0)));
        assert_eq!(connection.transport.sent.last().unwrap().command, CLSE);
    }

    #[test]
    fn a_refused_service_opens_nothing() {
        let mut fake = Fake::default();
        authorized(&mut fake);
        fake.push(CLSE, 0, 1, &[]);
        let mut connection =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false))
                .unwrap();
        let result = connection.shell(
            "id",
            10,
            Duration::from_secs(5),
            &AtomicBool::new(false),
            &|_| Ok(()),
        );
        assert_eq!(result.err(), Some(Error::Refused));
    }

    fn sync(id: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut packet = id.to_vec();
        packet.extend_from_slice(&(data.len() as u32).to_le_bytes());
        packet.extend_from_slice(data);
        packet
    }

    #[test]
    fn pull_reassembles_data_split_across_writes() {
        let mut fake = Fake::default();
        authorized(&mut fake);
        fake.push(OKAY, 9, 1, &[]); // sync: opened
        fake.push(OKAY, 9, 1, &[]); // RECV acknowledged
        let mut body = sync(b"DATA", b"hello ");
        body.extend(sync(b"DATA", b"world"));
        body.extend(sync(b"DONE", b""));
        fake.push(WRTE, 9, 1, &body[..10]);
        fake.push(WRTE, 9, 1, &body[10..]);
        fake.push(OKAY, 9, 1, &[]); // QUIT acknowledged
        let mut connection =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false))
                .unwrap();
        let mut out = Vec::new();
        let total = connection
            .pull(
                "/data/r.zip",
                &mut out,
                Duration::from_secs(5),
                &AtomicBool::new(false),
                &|_| Ok(()),
            )
            .unwrap();
        assert_eq!((total, out.as_slice()), (11, &b"hello world"[..]));
        let recv = &connection.transport.sent[3];
        assert_eq!(recv.command, WRTE);
        assert_eq!(&recv.payload[..4], b"RECV");
    }

    #[test]
    fn a_full_disk_during_a_pull_is_this_computer_s_failure() {
        struct Full;
        impl io::Write for Full {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::StorageFull.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut fake = Fake::default();
        authorized(&mut fake);
        fake.push(OKAY, 9, 1, &[]);
        fake.push(OKAY, 9, 1, &[]);
        fake.push(WRTE, 9, 1, &sync(b"DATA", &[1; 100]));
        let mut connection =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false))
                .unwrap();
        let error = connection
            .pull(
                "/f",
                &mut Full,
                Duration::from_secs(5),
                &AtomicBool::new(false),
                &|_| Ok(()),
            )
            .unwrap_err();
        assert_eq!(error, Error::Local(io::ErrorKind::StorageFull));
        assert_eq!(error.code(), "insufficient_disk_space");
        assert_eq!(
            Error::Local(io::ErrorKind::PermissionDenied).code(),
            "acquisition_failed"
        );
    }

    #[test]
    fn pull_stops_when_its_budget_says_so_or_the_phone_fails() {
        let mut fake = Fake::default();
        authorized(&mut fake);
        fake.push(OKAY, 9, 1, &[]);
        fake.push(OKAY, 9, 1, &[]);
        fake.push(WRTE, 9, 1, &sync(b"DATA", &[1; 100]));
        let mut connection =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false))
                .unwrap();
        let mut out = Vec::new();
        let result = connection.pull(
            "/f",
            &mut out,
            Duration::from_secs(5),
            &AtomicBool::new(false),
            &|n| {
                if n > 50 {
                    Err(Error::TooLarge)
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(result.err(), Some(Error::TooLarge));

        let mut fake = Fake::default();
        authorized(&mut fake);
        fake.push(OKAY, 9, 1, &[]);
        fake.push(OKAY, 9, 1, &[]);
        fake.push(WRTE, 9, 1, &sync(b"FAIL", b"No such file"));
        let mut connection =
            Connection::connect(fake, "K", Duration::from_secs(1), &AtomicBool::new(false))
                .unwrap();
        let result = connection.pull(
            "/missing",
            &mut Vec::new(),
            Duration::from_secs(5),
            &AtomicBool::new(false),
            &|_| Ok(()),
        );
        assert_eq!(result.err(), Some(Error::Refused));
    }

    #[test]
    fn cancelling_stops_a_wait() {
        let mut fake = Fake::default();
        fake.push(AUTH, AUTH_TOKEN, 0, &TOKEN);
        let cancel = AtomicBool::new(true);
        let result = Connection::connect(fake, "K", Duration::from_secs(60), &cancel);
        assert_eq!(result.err(), Some(Error::Cancelled));
    }
}
