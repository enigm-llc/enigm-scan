//! Android over USB without an ADB server, for Windows: there, ADB can only
//! listen on a loopback port that any local process could reach. The app
//! speaks ADB's protocol itself over the phone's USB interface, held for the
//! whole session. The protocol and the key encoding are shared and tested
//! here; the Windows USB transport and key generation live in `windows`.
pub mod key;
pub mod protocol;
pub mod session;
#[cfg(windows)]
pub mod windows;
