//! Windows side of the direct session: finding phones' ADB interfaces,
//! holding one for this process alone through WinUSB, and the session key
//! from CNG. `winusb.dll`, `bcrypt.dll`, `setupapi.dll` and `advapi32.dll`
//! are loaded from System32 only, by name at run time, so a DLL placed next
//! to the portable app is never loaded and the executable imports none of
//! them. AOSP's AdbWinApi is not used: it opens interfaces shared.
use super::{
    key,
    protocol::{transfer_size, Transport},
    session::{Interface, OpenError, Usb},
};
use std::{
    ffi::c_void,
    io,
    ptr::{null, null_mut},
    sync::OnceLock,
    time::Duration,
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{
            CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_SEM_TIMEOUT,
            ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE,
            INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        },
        System::{
            LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
            Threading::{CreateEventW, ResetEvent, WaitForSingleObject},
        },
    },
};

/// The interface class Google's USB driver registers for ADB.
const ANDROID_INTERFACE: GUID = GUID::from_u128(0xf72fe0d4_cbcb_407d_8814_9ed673d0dd6b);
/// ADB's USB interface: vendor class 0xff, subclass 0x42, protocol 0x01.
const ADB_COMPATIBLE_ID: &str = "usb\\class_ff&subclass_42&prot_01";

const DIGCF_PRESENT: u32 = 0x2;
const DIGCF_ALLCLASSES: u32 = 0x4;
const DIGCF_DEVICEINTERFACE: u32 = 0x10;
const SPDRP_COMPATIBLEIDS: u32 = 0x2;
const SPDRP_SERVICE: u32 = 0x4;
const SPDRP_LOCATION_PATHS: u32 = 0x23;
const DICS_FLAG_GLOBAL: u32 = 0x1;
const DIREG_DEV: u32 = 0x1;
const DIREG_DRV: u32 = 0x2;
const KEY_READ: u32 = 0x20019;
const PIPE_TRANSFER_TIMEOUT: u32 = 0x03;
const SHORT_PACKET_TERMINATE: u32 = 0x01;
const USBD_PIPE_TYPE_BULK: i32 = 2;
/// Longest a write to the phone may take.
const WRITE_TIMEOUT_MS: u32 = 120_000;
/// Most that is read from the phone at once: a multiple of every USB packet
/// size.
const READ_SIZE: usize = 1024 * 1024;

#[repr(C)]
struct DevInfoData {
    size: u32,
    class: GUID,
    instance: u32,
    reserved: usize,
}
#[repr(C)]
struct InterfaceData {
    size: u32,
    class: GUID,
    flags: u32,
    reserved: usize,
}
#[repr(C)]
#[derive(Default)]
struct InterfaceDescriptor {
    length: u8,
    descriptor_type: u8,
    number: u8,
    alternate: u8,
    endpoints: u8,
    class: u8,
    subclass: u8,
    protocol: u8,
    name: u8,
}
#[repr(C)]
#[derive(Default)]
struct PipeInformation {
    kind: i32,
    id: u8,
    max_packet: u16,
    interval: u8,
}

/// OVERLAPPED, for reads that stay posted while the app waits.
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: HANDLE,
}

type Bool = i32;
type Set = *mut c_void;

/// Functions resolved from the System32 DLLs.
struct Api {
    get_class_devs: unsafe extern "system" fn(*const GUID, *const u16, isize, u32) -> Set,
    enum_device_info: unsafe extern "system" fn(Set, u32, *mut DevInfoData) -> Bool,
    enum_interfaces: unsafe extern "system" fn(
        Set,
        *const DevInfoData,
        *const GUID,
        u32,
        *mut InterfaceData,
    ) -> Bool,
    interface_detail: unsafe extern "system" fn(
        Set,
        *const InterfaceData,
        *mut u8,
        u32,
        *mut u32,
        *mut DevInfoData,
    ) -> Bool,
    instance_id:
        unsafe extern "system" fn(Set, *const DevInfoData, *mut u16, u32, *mut u32) -> Bool,
    registry_property: unsafe extern "system" fn(
        Set,
        *const DevInfoData,
        u32,
        *mut u32,
        *mut u8,
        u32,
        *mut u32,
    ) -> Bool,
    open_dev_reg_key:
        unsafe extern "system" fn(Set, *const DevInfoData, u32, u32, u32, u32) -> isize,
    destroy_list: unsafe extern "system" fn(Set) -> Bool,
    reg_query_value:
        unsafe extern "system" fn(isize, *const u16, *mut u32, *mut u32, *mut u8, *mut u32) -> i32,
    reg_close: unsafe extern "system" fn(isize) -> i32,
    winusb_initialize: unsafe extern "system" fn(HANDLE, *mut *mut c_void) -> Bool,
    winusb_free: unsafe extern "system" fn(*mut c_void) -> Bool,
    winusb_interface_settings:
        unsafe extern "system" fn(*mut c_void, u8, *mut InterfaceDescriptor) -> Bool,
    winusb_query_pipe: unsafe extern "system" fn(*mut c_void, u8, u8, *mut PipeInformation) -> Bool,
    winusb_set_pipe_policy:
        unsafe extern "system" fn(*mut c_void, u8, u32, u32, *const c_void) -> Bool,
    winusb_read:
        unsafe extern "system" fn(*mut c_void, u8, *mut u8, u32, *mut u32, *const c_void) -> Bool,
    winusb_write:
        unsafe extern "system" fn(*mut c_void, u8, *const u8, u32, *mut u32, *const c_void) -> Bool,
    winusb_result:
        unsafe extern "system" fn(*mut c_void, *const Overlapped, *mut u32, Bool) -> Bool,
    winusb_abort: unsafe extern "system" fn(*mut c_void, u8) -> Bool,
    bcrypt_open: unsafe extern "system" fn(*mut *mut c_void, *const u16, *const u16, u32) -> i32,
    bcrypt_generate: unsafe extern "system" fn(*mut c_void, *mut *mut c_void, u32, u32) -> i32,
    bcrypt_finalize: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    bcrypt_export: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const u16,
        *mut u8,
        u32,
        *mut u32,
        u32,
    ) -> i32,
    bcrypt_destroy_key: unsafe extern "system" fn(*mut c_void) -> i32,
    bcrypt_close: unsafe extern "system" fn(*mut c_void, u32) -> i32,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn system_library(name: &str) -> Option<HMODULE> {
    let name = wide(name);
    // SAFETY: a NUL-terminated name; System32 is the only place searched.
    let module = unsafe { LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    (!module.is_null()).then_some(module)
}

fn api() -> Result<&'static Api, String> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    API.get_or_init(|| {
        let setupapi = system_library("setupapi.dll")?;
        let advapi = system_library("advapi32.dll")?;
        let winusb = system_library("winusb.dll")?;
        let bcrypt = system_library("bcrypt.dll")?;
        macro_rules! resolve {
            ($module:expr, $name:literal) => {{
                // SAFETY: the symbol's documented signature is the field's
                // type, and both are plain function pointers.
                let address = unsafe { GetProcAddress($module, concat!($name, "\0").as_ptr()) }?;
                unsafe { std::mem::transmute_copy(&address) }
            }};
        }
        Some(Api {
            get_class_devs: resolve!(setupapi, "SetupDiGetClassDevsW"),
            enum_device_info: resolve!(setupapi, "SetupDiEnumDeviceInfo"),
            enum_interfaces: resolve!(setupapi, "SetupDiEnumDeviceInterfaces"),
            interface_detail: resolve!(setupapi, "SetupDiGetDeviceInterfaceDetailW"),
            instance_id: resolve!(setupapi, "SetupDiGetDeviceInstanceIdW"),
            registry_property: resolve!(setupapi, "SetupDiGetDeviceRegistryPropertyW"),
            open_dev_reg_key: resolve!(setupapi, "SetupDiOpenDevRegKey"),
            destroy_list: resolve!(setupapi, "SetupDiDestroyDeviceInfoList"),
            reg_query_value: resolve!(advapi, "RegQueryValueExW"),
            reg_close: resolve!(advapi, "RegCloseKey"),
            winusb_initialize: resolve!(winusb, "WinUsb_Initialize"),
            winusb_free: resolve!(winusb, "WinUsb_Free"),
            winusb_interface_settings: resolve!(winusb, "WinUsb_QueryInterfaceSettings"),
            winusb_query_pipe: resolve!(winusb, "WinUsb_QueryPipe"),
            winusb_set_pipe_policy: resolve!(winusb, "WinUsb_SetPipePolicy"),
            winusb_read: resolve!(winusb, "WinUsb_ReadPipe"),
            winusb_write: resolve!(winusb, "WinUsb_WritePipe"),
            winusb_result: resolve!(winusb, "WinUsb_GetOverlappedResult"),
            winusb_abort: resolve!(winusb, "WinUsb_AbortPipe"),
            bcrypt_open: resolve!(bcrypt, "BCryptOpenAlgorithmProvider"),
            bcrypt_generate: resolve!(bcrypt, "BCryptGenerateKeyPair"),
            bcrypt_finalize: resolve!(bcrypt, "BCryptFinalizeKeyPair"),
            bcrypt_export: resolve!(bcrypt, "BCryptExportKey"),
            bcrypt_destroy_key: resolve!(bcrypt, "BCryptDestroyKey"),
            bcrypt_close: resolve!(bcrypt, "BCryptCloseAlgorithmProvider"),
        })
    })
    .as_ref()
    .ok_or_else(|| "adb_usb_unavailable".to_string())
}

/// A device information list, destroyed when dropped.
struct List<'a>(&'a Api, Set);
impl Drop for List<'_> {
    fn drop(&mut self) {
        // SAFETY: a list this module created and has not destroyed.
        unsafe { (self.0.destroy_list)(self.1) };
    }
}
impl<'a> List<'a> {
    fn new(
        api: &'a Api,
        class: Option<&GUID>,
        enumerator: Option<&str>,
        flags: u32,
    ) -> Option<Self> {
        let enumerator = enumerator.map(wide);
        // SAFETY: optional GUID and NUL-terminated enumerator outlive the call.
        let set = unsafe {
            (api.get_class_devs)(
                class.map_or(null(), |g| g as *const GUID),
                enumerator.as_ref().map_or(null(), Vec::as_ptr),
                0,
                flags,
            )
        };
        (set as isize != -1 && !set.is_null()).then_some(Self(api, set))
    }
    fn device(&self, index: u32) -> Option<DevInfoData> {
        let mut data = DevInfoData {
            size: std::mem::size_of::<DevInfoData>() as u32,
            class: GUID::from_u128(0),
            instance: 0,
            reserved: 0,
        };
        // SAFETY: `data` is sized as the API requires.
        (unsafe { (self.0.enum_device_info)(self.1, index, &mut data) } != 0).then_some(data)
    }
    fn instance_id(&self, device: &DevInfoData) -> Option<String> {
        let mut buffer = vec![0u16; 512];
        let mut needed = 0;
        // SAFETY: buffer length given in characters.
        let ok = unsafe {
            (self.0.instance_id)(
                self.1,
                device,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut needed,
            )
        };
        (ok != 0).then(|| from_wide(&buffer))
    }
    /// A REG_MULTI_SZ property as its strings.
    fn strings(&self, device: &DevInfoData, property: u32) -> Vec<String> {
        let mut buffer = vec![0u8; 4096];
        let mut needed = 0;
        // SAFETY: buffer length given in bytes.
        let ok = unsafe {
            (self.0.registry_property)(
                self.1,
                device,
                property,
                null_mut(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Vec::new();
        }
        multi_sz(&buffer[..(needed as usize).min(buffer.len())])
    }
    /// The interface classes a device's driver registered, from its key.
    fn interface_classes(&self, device: &DevInfoData) -> Vec<GUID> {
        // SAFETY: valid list and device; the key is closed below.
        let key = unsafe {
            (self.0.open_dev_reg_key)(self.1, device, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ)
        };
        if key == -1 || key == 0 {
            return Vec::new();
        }
        let mut found = Vec::new();
        for name in ["DeviceInterfaceGUIDs", "DeviceInterfaceGUID"] {
            let name = wide(name);
            let mut buffer = vec![0u8; 2048];
            let mut length = buffer.len() as u32;
            // SAFETY: buffer and length describe the same memory.
            let status = unsafe {
                (self.0.reg_query_value)(
                    key,
                    name.as_ptr(),
                    null_mut(),
                    null_mut(),
                    buffer.as_mut_ptr(),
                    &mut length,
                )
            };
            if status == 0 {
                found.extend(
                    multi_sz(&buffer[..(length as usize).min(buffer.len())])
                        .iter()
                        .filter_map(|text| parse_guid(text)),
                );
            }
        }
        // SAFETY: the key opened above.
        unsafe { (self.0.reg_close)(key) };
        found
    }
    /// The INF file of the driver installed for a device, from its driver key.
    fn driver_inf(&self, device: &DevInfoData) -> Option<String> {
        // SAFETY: valid list and device; the key is closed below.
        let key = unsafe {
            (self.0.open_dev_reg_key)(self.1, device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ)
        };
        if key == -1 || key == 0 {
            return None;
        }
        let name = wide("InfPath");
        let mut buffer = vec![0u8; 520];
        let mut length = buffer.len() as u32;
        // SAFETY: buffer and length describe the same memory.
        let status = unsafe {
            (self.0.reg_query_value)(
                key,
                name.as_ptr(),
                null_mut(),
                null_mut(),
                buffer.as_mut_ptr(),
                &mut length,
            )
        };
        // SAFETY: the key opened above.
        unsafe { (self.0.reg_close)(key) };
        if status != 0 {
            return None;
        }
        multi_sz(&buffer[..(length as usize).min(buffer.len())])
            .into_iter()
            .next()
    }
    /// The first device interface path of `class` in this list.
    fn interface_path(&self, class: &GUID) -> Option<String> {
        let mut data = InterfaceData {
            size: std::mem::size_of::<InterfaceData>() as u32,
            class: GUID::from_u128(0),
            flags: 0,
            reserved: 0,
        };
        // SAFETY: `data` is sized as the API requires.
        if unsafe { (self.0.enum_interfaces)(self.1, null(), class, 0, &mut data) } == 0 {
            return None;
        }
        // SP_DEVICE_INTERFACE_DETAIL_DATA_W: a size field, then the path.
        let mut buffer = vec![0u8; 4096];
        let header: u32 = if cfg!(target_pointer_width = "64") {
            8
        } else {
            6
        };
        buffer[..4].copy_from_slice(&header.to_le_bytes());
        // SAFETY: buffer length given in bytes; it starts with cbSize.
        let ok = unsafe {
            (self.0.interface_detail)(
                self.1,
                &data,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                null_mut(),
                null_mut(),
            )
        };
        if ok == 0 {
            return None;
        }
        let path: Vec<u16> = buffer[4..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        Some(from_wide(&path))
    }
}

fn from_wide(text: &[u16]) -> String {
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}

fn multi_sz(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    units
        .split(|&c| c == 0)
        .filter(|part| !part.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

fn parse_guid(text: &str) -> Option<GUID> {
    let hex: String = text
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .chars()
        .filter(|&c| c != '-')
        .collect();
    (hex.len() == 32)
        .then(|| u128::from_str_radix(&hex, 16).ok())
        .flatten()
        .map(GUID::from_u128)
}

/// An open handle, closed when dropped.
struct File(HANDLE);
// SAFETY: a file handle may be used and closed from any thread.
unsafe impl Send for File {}
impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: a handle this module opened and has not closed.
        unsafe { CloseHandle(self.0) };
    }
}

/// How Windows refuses an open of an interface someone holds, for the one
/// driver setup `open` accepts: a sharing conflict when the holder asked for
/// no sharing, or, as WinUSB allows one open handle per interface whatever
/// the sharing, "access denied". That code can also be the interface's
/// permissions, so it counts only when an open asking for no access, which
/// needs only rights this account was just granted for reading and writing,
/// is refused the same way.
fn held(interface: &Interface, code: u32) -> bool {
    interface.validated
        && (code == ERROR_SHARING_VIOLATION
            || (code == ERROR_ACCESS_DENIED
                && matches!(
                    open_file(&interface.path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE),
                    Err(ERROR_ACCESS_DENIED)
                )))
}
/// The one driver setup whose refusals were measured: Microsoft's WinUSB
/// from Windows' own `winusb.inf`, not a copy or another vendor's INF.
fn is_validated_driver(service: Option<&str>, inf: Option<&str>) -> bool {
    service.is_some_and(|name| name.eq_ignore_ascii_case("WinUSB"))
        && inf.is_some_and(|name| name.eq_ignore_ascii_case("winusb.inf"))
}
fn open_file(path: &str, access: u32, share: u32) -> Result<File, u32> {
    let path = wide(path);
    // SAFETY: NUL-terminated path; no security attributes or template.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            share,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: reads this thread's last error.
        Err(unsafe { GetLastError() })
    } else {
        Ok(File(handle))
    }
}

/// A read from the phone and the memory it fills. Cancelling a WinUSB
/// transfer that timed out can lose data that was arriving, so a read stays
/// posted across waits until it completes or the link is dropped.
struct Read {
    overlapped: Overlapped,
    buffer: Vec<u8>,
}

/// The phone's ADB interface, held by this process alone.
pub struct Link {
    winusb: *mut c_void,
    input: u8,
    output: u8,
    /// The most bytes one packet from the phone holds.
    packet: usize,
    api: &'static Api,
    read: Box<Read>,
    posted: bool,
    /// Received from the phone and not yet handed to the protocol.
    received: Vec<u8>,
    taken: usize,
    // Closed after the WinUSB handle (fields drop in order after `drop`).
    event: File,
    _file: File,
}
// SAFETY: WinUSB handles may be used from any thread; one user at a time.
unsafe impl Send for Link {}
impl Drop for Link {
    fn drop(&mut self) {
        // SAFETY: the WinUSB handle this link initialised; a posted read is
        // cancelled and waited for before its memory is freed.
        unsafe {
            if self.posted {
                (self.api.winusb_abort)(self.winusb, self.input);
                let mut read = 0u32;
                (self.api.winusb_result)(self.winusb, &self.read.overlapped, &mut read, 1);
            }
            (self.api.winusb_free)(self.winusb);
        }
    }
}
impl Link {
    /// Waits up to `timeout` for the next transfer from the phone, posting
    /// a read for `needed` bytes first if none is.
    fn wait(&mut self, needed: usize, timeout: Duration) -> io::Result<()> {
        if !self.posted {
            self.read.overlapped = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                event: self.event.0,
            };
            let mut read = 0u32;
            // SAFETY: the event this link created; `read` lives in a box
            // this link keeps until the transfer is over (see `drop`).
            let ok = unsafe {
                ResetEvent(self.event.0);
                (self.api.winusb_read)(
                    self.winusb,
                    self.input,
                    self.read.buffer.as_mut_ptr(),
                    transfer_size(needed, self.packet, READ_SIZE) as u32,
                    &mut read,
                    (&raw const self.read.overlapped).cast(),
                )
            };
            // SAFETY: reads this thread's last error.
            if ok == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
                return Err(last_error());
            }
            self.posted = true;
        }
        let wait = timeout.as_millis().min(u128::from(u32::MAX - 1)) as u32;
        // SAFETY: the event this link created.
        match unsafe { WaitForSingleObject(self.event.0, wait) } {
            WAIT_OBJECT_0 => {}
            WAIT_TIMEOUT => return Err(io::ErrorKind::TimedOut.into()),
            _ => return Err(last_error()),
        }
        let mut read = 0u32;
        // SAFETY: the read posted above, now complete.
        let ok =
            unsafe { (self.api.winusb_result)(self.winusb, &self.read.overlapped, &mut read, 0) };
        self.posted = false;
        if ok == 0 {
            return Err(last_error());
        }
        self.received.clear();
        self.received
            .extend_from_slice(&self.read.buffer[..(read as usize).min(READ_SIZE)]);
        self.taken = 0;
        Ok(())
    }
    fn set_policy(&self, pipe: u8, policy: u32, value: &[u8]) -> bool {
        // SAFETY: `value` points to `value.len()` bytes.
        unsafe {
            (self.api.winusb_set_pipe_policy)(
                self.winusb,
                pipe,
                policy,
                value.len() as u32,
                value.as_ptr().cast(),
            ) != 0
        }
    }
}
fn last_error() -> io::Error {
    // SAFETY: reads this thread's last error.
    let code = unsafe { GetLastError() };
    if code == ERROR_SEM_TIMEOUT {
        io::ErrorKind::TimedOut.into()
    } else {
        io::Error::from_raw_os_error(code as i32)
    }
}
impl Transport for Link {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        let mut sent = 0u32;
        // SAFETY: `data` is valid for its length; synchronous call.
        let ok = unsafe {
            (self.api.winusb_write)(
                self.winusb,
                self.output,
                data.as_ptr(),
                data.len() as u32,
                &mut sent,
                null(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        if sent as usize != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
    fn receive(&mut self, buffer: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if self.taken == self.received.len() {
            self.wait(buffer.len(), timeout)?;
        }
        let waiting = &self.received[self.taken..];
        let count = waiting.len().min(buffer.len());
        buffer[..count].copy_from_slice(&waiting[..count]);
        self.taken += count;
        Ok(count)
    }
}

pub struct WindowsUsb;

impl Usb for WindowsUsb {
    type Link = Link;

    fn interfaces(&self) -> Result<Vec<Interface>, String> {
        let api = api()?;
        let devices = List::new(api, None, Some("USB"), DIGCF_PRESENT | DIGCF_ALLCLASSES)
            .ok_or("device_enumeration_failed")?;
        let mut found = Vec::new();
        for index in 0..4096 {
            let Some(device) = devices.device(index) else {
                break;
            };
            let adb = devices
                .strings(&device, SPDRP_COMPATIBLEIDS)
                .iter()
                .any(|id| id.to_ascii_lowercase() == ADB_COMPATIBLE_ID);
            if !adb {
                continue;
            }
            let Some(instance) = devices.instance_id(&device) else {
                continue;
            };
            let Some(location) = devices
                .strings(&device, SPDRP_LOCATION_PATHS)
                .into_iter()
                .next()
            else {
                continue;
            };
            let mut classes = devices.interface_classes(&device);
            classes.push(ANDROID_INTERFACE);
            let path = classes.iter().find_map(|class| {
                List::new(
                    api,
                    Some(class),
                    Some(&instance),
                    DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
                )?
                .interface_path(class)
            });
            let validated = is_validated_driver(
                devices
                    .strings(&device, SPDRP_SERVICE)
                    .first()
                    .map(String::as_str),
                devices.driver_inf(&device).as_deref(),
            );
            if let Some(path) = path {
                found.push(Interface {
                    instance,
                    location,
                    path,
                    validated,
                });
            }
            if found.len() >= 16 {
                break;
            }
        }
        Ok(found)
    }

    fn open(&self, interface: &Interface) -> Result<Link, OpenError> {
        // Only the driver setup whose behaviour was measured is used; any
        // other is refused before the device is opened at all.
        if !interface.validated {
            return Err(OpenError::NotExclusive);
        }
        let api = api().map_err(|_| OpenError::Unavailable)?;
        let file = open_file(&interface.path, GENERIC_READ | GENERIC_WRITE, 0).map_err(|code| {
            if held(interface, code) {
                OpenError::Busy
            } else {
                OpenError::Unavailable
            }
        })?;
        if !self.exclusive(interface) {
            return Err(OpenError::NotExclusive);
        }
        // SAFETY: an unnamed manual-reset event, not signalled.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        if event.is_null() {
            return Err(OpenError::Unavailable);
        }
        let event = File(event);
        let mut winusb = null_mut();
        // SAFETY: an open device handle; WinUSB writes its own handle.
        if unsafe { (api.winusb_initialize)(file.0, &mut winusb) } == 0 {
            // Not a WinUSB-bound interface (an OEM driver, for instance):
            // nothing proves how it shares, so it is not used.
            return Err(OpenError::NotExclusive);
        }
        let mut link = Link {
            winusb,
            input: 0,
            output: 0,
            packet: 0,
            api,
            read: Box::new(Read {
                overlapped: Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    event: event.0,
                },
                buffer: vec![0; READ_SIZE],
            }),
            posted: false,
            received: Vec::new(),
            taken: 0,
            event,
            _file: file,
        };
        let mut descriptor = InterfaceDescriptor::default();
        // SAFETY: `descriptor` matches USB_INTERFACE_DESCRIPTOR.
        if unsafe { (api.winusb_interface_settings)(link.winusb, 0, &mut descriptor) } == 0
            || (descriptor.class, descriptor.subclass, descriptor.protocol) != (0xff, 0x42, 0x01)
        {
            return Err(OpenError::Unavailable);
        }
        for index in 0..descriptor.endpoints {
            let mut pipe = PipeInformation::default();
            // SAFETY: `pipe` matches WINUSB_PIPE_INFORMATION.
            if unsafe { (api.winusb_query_pipe)(link.winusb, 0, index, &mut pipe) } == 0 {
                return Err(OpenError::Unavailable);
            }
            if pipe.kind == USBD_PIPE_TYPE_BULK {
                if pipe.id & 0x80 != 0 {
                    link.input = pipe.id;
                    link.packet = usize::from(pipe.max_packet);
                } else {
                    link.output = pipe.id;
                }
            }
        }
        if link.input == 0
            || link.output == 0
            || link.packet == 0
            || !link.set_policy(link.output, SHORT_PACKET_TERMINATE, &[1])
            || !link.set_policy(
                link.output,
                PIPE_TRANSFER_TIMEOUT,
                &WRITE_TIMEOUT_MS.to_le_bytes(),
            )
        {
            return Err(OpenError::Unavailable);
        }
        Ok(link)
    }

    /// Only a second open refused while this process holds the interface,
    /// with the sharing AdbWinApi uses, proves that no one else can open it.
    fn exclusive(&self, interface: &Interface) -> bool {
        match open_file(
            &interface.path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
        ) {
            Ok(_second) => false,
            Err(code) => held(interface, code),
        }
    }

    fn public_key(&self) -> Result<String, String> {
        let api = api()?;
        let failed = || "adb_key_failed".to_string();
        let mut algorithm = null_mut();
        let rsa = wide("RSA");
        // SAFETY: CNG writes the provider handle; closed below on every path.
        if unsafe { (api.bcrypt_open)(&mut algorithm, rsa.as_ptr(), null(), 0) } != 0 {
            return Err(failed());
        }
        let result = (|| {
            let mut pair = null_mut();
            // SAFETY: valid provider; the key is destroyed below on every path.
            if unsafe { (api.bcrypt_generate)(algorithm, &mut pair, 2048, 0) } != 0 {
                return Err(failed());
            }
            let exported = (|| {
                // SAFETY: a key pair this function generated.
                if unsafe { (api.bcrypt_finalize)(pair, 0) } != 0 {
                    return Err(failed());
                }
                let kind = wide("RSAPUBLICBLOB");
                let mut blob = vec![0u8; 1024];
                let mut length = 0u32;
                // SAFETY: buffer length given in bytes; only the public part.
                let status = unsafe {
                    (api.bcrypt_export)(
                        pair,
                        null_mut(),
                        kind.as_ptr(),
                        blob.as_mut_ptr(),
                        blob.len() as u32,
                        &mut length,
                        0,
                    )
                };
                if status != 0 {
                    return Err(failed());
                }
                blob.truncate(length as usize);
                Ok(blob)
            })();
            // SAFETY: the key generated above; its private part never left CNG.
            unsafe { (api.bcrypt_destroy_key)(pair) };
            exported
        })();
        // SAFETY: the provider opened above.
        unsafe { (api.bcrypt_close)(algorithm, 0) };
        let blob = result?;
        let (exponent, modulus) = rsa_public_blob(&blob).ok_or_else(failed)?;
        key::public_key_text(modulus, exponent, "enigm-scan").map_err(|_| failed())
    }
}

/// BCRYPT_RSAKEY_BLOB ("RSA1"): sizes, then exponent and modulus, big-endian.
fn rsa_public_blob(blob: &[u8]) -> Option<(u32, &[u8])> {
    let word = |i: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            blob.get(i * 4..i * 4 + 4)?.try_into().ok()?,
        ))
    };
    if word(0)? != 0x3141_5352 || word(1)? != 2048 {
        return None;
    }
    let (exponent_len, modulus_len) = (word(2)? as usize, word(3)? as usize);
    if exponent_len == 0 || exponent_len > 4 || modulus_len != key::MODULUS_BYTES {
        return None;
    }
    let exponent = blob.get(24..24 + exponent_len)?;
    let modulus = blob.get(24 + exponent_len..24 + exponent_len + modulus_len)?;
    let exponent = exponent
        .iter()
        .fold(0u32, |value, byte| (value << 8) | *byte as u32);
    Some((exponent, modulus))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adb_direct::session::Direct;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn reads_the_public_part_cng_exports() {
        let mut blob = Vec::new();
        for word in [0x3141_5352u32, 2048, 3, 256, 0, 0] {
            blob.extend_from_slice(&word.to_le_bytes());
        }
        blob.extend_from_slice(&[0x01, 0x00, 0x01]);
        blob.extend((0..256).map(|i| i as u8 | 0x81));
        let (exponent, modulus) = rsa_public_blob(&blob).unwrap();
        assert_eq!(exponent, 65537);
        assert_eq!(modulus.len(), 256);
        // A private blob ("RSA2"), another size or a short blob is refused.
        let mut private = blob.clone();
        private[..4].copy_from_slice(&0x3241_5352u32.to_le_bytes());
        assert!(rsa_public_blob(&private).is_none());
        assert!(rsa_public_blob(&blob[..200]).is_none());
    }

    #[test]
    fn makes_a_new_key_each_time() {
        let first = WindowsUsb.public_key().unwrap();
        let second = WindowsUsb.public_key().unwrap();
        assert_ne!(first, second);
        assert!(first.ends_with(" enigm-scan"));
    }

    #[test]
    fn only_windows_own_winusb_setup_is_the_validated_one() {
        assert!(is_validated_driver(Some("WinUSB"), Some("winusb.inf")));
        assert!(is_validated_driver(Some("WINUSB"), Some("WINUSB.INF")));
        // Google's or a vendor's INF on WinUSB, another driver, or unknown.
        assert!(!is_validated_driver(Some("WinUSB"), Some("oem12.inf")));
        assert!(!is_validated_driver(
            Some("WinUSB"),
            Some("android_winusb.inf")
        ));
        assert!(!is_validated_driver(Some("ssudadb"), Some("winusb.inf")));
        assert!(!is_validated_driver(None, Some("winusb.inf")));
        assert!(!is_validated_driver(Some("WinUSB"), None));
    }

    #[test]
    fn listing_works_without_phones() {
        // On a computer with no phone this lists nothing; with one, it is
        // only listed, never opened.
        assert!(WindowsUsb.interfaces().is_ok());
    }

    /// With a test phone plugged in and `ENIGM_ADB_DIRECT_PHONE=1`: waits for
    /// USB debugging to be allowed, runs a command and a copy, then holds the
    /// session for `ENIGM_ADB_DIRECT_HOLD` seconds so a separate program can
    /// check that the interface cannot be opened meanwhile.
    #[test]
    #[ignore]
    fn with_a_test_phone() {
        if std::env::var("ENIGM_ADB_DIRECT_PHONE").as_deref() != Ok("1") {
            return;
        }
        let interfaces = WindowsUsb.interfaces().unwrap();
        for interface in &interfaces {
            println!(
                "interface {}\n  location {}\n  path {}",
                interface.instance, interface.location, interface.path
            );
        }
        let direct = Direct::new(WindowsUsb);
        let work = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let run = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            direct.run(&args, work.path(), &cancel, Duration::from_secs(120), None)
        };
        let mut ready = None;
        for _ in 0..180 {
            let listing = String::from_utf8(run(&["devices", "-l"]).unwrap().stdout).unwrap();
            println!("{}", listing.trim_end());
            ready = listing
                .lines()
                .find(|line| line.contains(" device "))
                .map(|line| line.split(' ').next().unwrap().to_string());
            if ready.is_some() || !listing.contains("authorizing") && listing.lines().count() > 1 {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let id = ready.expect("no phone allowed USB debugging");
        let model = run(&["-s", &id, "shell", "getprop", "ro.product.model"]).unwrap();
        println!(
            "model {:?} exit {:?}",
            String::from_utf8_lossy(&model.stdout).trim(),
            model.code
        );
        let packages = run(&["-s", &id, "shell", "pm list packages"]).unwrap();
        println!(
            "packages {}",
            String::from_utf8_lossy(&packages.stdout).lines().count()
        );
        // Every Android has the framework's resources package.
        let framework = run(&["-s", &id, "shell", "pm", "path", "android"]).unwrap();
        let remote = String::from_utf8_lossy(&framework.stdout)
            .trim()
            .trim_start_matches("package:")
            .to_string();
        let local = work.path().join("framework.apk");
        let pulled = run(&["-s", &id, "pull", &remote, local.to_str().unwrap()]).unwrap();
        println!(
            "pull exit {:?}, {} bytes",
            pulled.code,
            std::fs::metadata(&local).map(|m| m.len()).unwrap_or(0)
        );
        let hold: u64 = std::env::var("ENIGM_ADB_DIRECT_HOLD")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        println!("holding for {hold} s");
        std::thread::sleep(Duration::from_secs(hold));
        assert!(run(&["-s", &id, "shell", "true"]).is_ok());
        assert!(direct.shutdown());
        println!("released");
    }
}
