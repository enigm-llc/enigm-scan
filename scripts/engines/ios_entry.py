# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright 2026 Enigm (https://enigm.io)
#
# This file uses pymobiledevice3, which is licensed under the GPL-3.0, so it is
# distributed under the GPL-3.0 or later (see LICENSES/GPL-3.0.txt), unlike the
# rest of Enigm Scan.
"""Narrow USB-only adapter to pinned pymobiledevice3 (separately GPL-3.0).
No CLI passthrough, restore, remote tunnel, firmware operation or Apple login.
"""
import asyncio
import json
import os
import plistlib
from pathlib import Path
import re
import socket
import shutil
import struct
import sys
import threading
import time
import uuid

VERSION = "11.45.0"
# The phone's network is observed for at least this long and for as long as
# the copy runs, up to NETWORK_MAX_SECONDS: spyware reports to its servers at
# intervals, so every minute the copy takes is a minute more to see it.
NETWORK_SECONDS = 120
NETWORK_MAX_SECONDS = 7200
# The capture file's limit, well inside what the analysis reads. Packets keep
# only what the analysis reads (see `kept_length`), so this holds millions of
# them, even while the phone downloads photos or updates.
CAPTURE_LIMIT_BYTES = 256 * 1024 ** 2
# Bytes kept after the IP and transport headers of an ordinary packet.
CAPTURE_TAIL = 32
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")
# If the phone ends the capture early it is started again, this many times.
CAPTURE_RESTARTS = 5
CAPTURE_RESTART_PAUSE = 1.0
# Starting pcapd must not hold back the copy (and the phone's prompts) for long.
CAPTURE_START_SECONDS = 20
DISCOVERY_SECONDS = 12
# Each phone's trust check, well inside the discovery deadline.
PROBE_SECONDS = 4
# How long the phone may show "Trust This Computer?" before we give up.
TRUST_SECONDS = 180
# A full 2 TB iPhone takes about two days to back up over USB; the runtime
# stops the adapter at 72 hours, this ends it just before.
BACKUP_SECONDS = 72 * 60 * 60 - 30
# Copies restarted when the phone dropped an unanswered passcode prompt.
PASSCODE_RETRIES = 2
PASSCODE_RETRY_PAUSE = 5
MIN_FREE_SPACE = 512 * 1024 ** 2
# Free space reported to the phone. Its MobileBackup2 estimate sizes the whole
# backup, but personal photo/video payloads are discarded while streaming, so
# the real requirement is usually far smaller. The local disk guard enforces the
# actual limit (see stream_transfer and acquire's budget).
REPORTED_FREE_SPACE = 4 * 1024 ** 4
USBMUX_PATHS = ("/var/run/usbmuxd", "/run/usbmuxd")
# The audit event of socket.sendmsg, checked by the socket class and the hook.
SENDMSG_EVENT = "socket.sendmsg"
_NATIVE_SOCKET = socket.socket
_USBMUX_BROKER = None
_USBMUX_BROKER_LOCK = threading.Lock()


class UsbmuxSocket(_NATIVE_SOCKET):
    """A normal socket whose one permitted pathname connect comes from the runtime."""

    def connect(self, address):
        sys.audit("socket.connect", self, address)
        if self.family != getattr(socket, "AF_UNIX", None) or address not in USBMUX_PATHS:
            raise PermissionError("usb_transport_only")
        if _USBMUX_BROKER is None:
            raise PermissionError("usb_transport_only")
        with _USBMUX_BROKER_LOCK:
            _USBMUX_BROKER.sendall(b"C")
            response, ancillary, flags, _ = _USBMUX_BROKER.recvmsg(
                1,
                socket.CMSG_SPACE(struct.calcsize("i")),
                getattr(socket, "MSG_CMSG_CLOEXEC", 0),
            )
        descriptors = []
        descriptor_size = struct.calcsize("i")
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                count = len(data) // descriptor_size
                descriptors.extend(struct.unpack(f"{count}i", data[:count * descriptor_size]))
        truncated = flags & (
            getattr(socket, "MSG_CTRUNC", 0) | getattr(socket, "MSG_TRUNC", 0)
        )
        if response != b"F" or truncated or len(descriptors) != 1:
            for descriptor in descriptors:
                os.close(descriptor)
            raise ConnectionError("usbmux_broker_failed")
        descriptor = descriptors[0]
        timeout = self.gettimeout()
        try:
            os.set_inheritable(descriptor, False)
            os.dup2(descriptor, self.fileno(), inheritable=False)
        finally:
            os.close(descriptor)
        # dup2 replaces the file description, including its blocking mode.
        self.settimeout(timeout)

    def connect_ex(self, address):
        try:
            self.connect(address)
        except OSError as error:
            return error.errno or 1
        return 0

    def sendmsg(self, buffers, ancdata=(), flags=0, address=None):
        sys.audit(SENDMSG_EVENT, self, address)
        if ancdata or address is not None:
            raise PermissionError("usb_transport_only")
        # seccomp rejects sendmsg because its destination is hidden in memory;
        # connected usbmuxd streams retain ordinary scatter/gather semantics.
        return self.send(b"".join(buffers), flags)


def install_usbmux_broker():
    """Use the anonymous descriptor capability supplied by the Linux runtime."""
    global _USBMUX_BROKER
    value = os.environ.pop("ENIGM_USBMUX_BROKER_FD", None)
    if value is None:
        return
    if os.name != "posix" or not value.isdigit() or int(value) <= 2:
        raise RuntimeError("invalid_usbmux_broker")
    try:
        _USBMUX_BROKER = _NATIVE_SOCKET(fileno=int(value))
        os.set_inheritable(_USBMUX_BROKER.fileno(), False)
    except OSError as error:
        raise RuntimeError("invalid_usbmux_broker") from error
    socket.socket = UsbmuxSocket


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:_.-]{0,127}", value) is not None


def usb_only(event, args):
    if event == "socket.connect":
        sock, address = args
        if sock.family == getattr(socket, "AF_UNIX", None) and address in USBMUX_PATHS:
            return
        if sock.family == socket.AF_INET and address == ("127.0.0.1", 27015):
            return
        raise PermissionError("usb_transport_only")
    if event == SENDMSG_EVENT and args[1] is None:
        # The Linux adapter translates this connected-stream operation to
        # send(); other platforms already restrict the preceding connect.
        return
    if event in {"socket.getaddrinfo", "socket.gethostbyname", "socket.sendto", SENDMSG_EVENT, "socket.bind"}:
        raise PermissionError("usb_transport_only")


async def stream_transfer(link, size, code, destination=None):
    """Drain arbitrarily large protocol frames with at most 64 KiB in memory."""
    from pymobiledevice3.services.device_link import CODE_FILE_DATA, SIZE_FORMAT, CODE_FORMAT
    while size and code == CODE_FILE_DATA:
        if size < 0:
            raise ValueError("invalid_transfer_frame")
        remaining = size
        while remaining:
            if destination is not None and shutil.disk_usage(link.root_path).free < MIN_FREE_SPACE:
                raise ValueError("insufficient_disk_space")
            chunk = await link._recvall(min(remaining, 64 * 1024))
            if not chunk:
                raise ValueError("incomplete_transfer_frame")
            SESSION["receivedBytes"] += len(chunk)
            if destination is not None:
                destination.write(chunk)
                SESSION["storedBytes"] += len(chunk)
            remaining -= len(chunk)
            await asyncio.sleep(0)  # cancellation and the disk guard remain responsive
        (size,) = struct.unpack(SIZE_FORMAT, await link._recvall(struct.calcsize(SIZE_FORMAT)))
        (code,) = struct.unpack(CODE_FORMAT, await link._recvall(struct.calcsize(CODE_FORMAT)))
        size -= struct.calcsize(CODE_FORMAT)
    if size < 0:
        raise ValueError("invalid_transfer_frame")
    return size, code


async def copy_item_over_existing(link, message):
    """DLMessageCopyItem, copying over a destination that already exists.
    pymobiledevice3 copies a folder with shutil.copytree, which fails with
    FileExistsError when the phone asks for a copy into a folder it created
    earlier in the same backup, and the whole copy stopped there."""
    from typing import cast
    from pymobiledevice3.safe_paths import resolve_device_path
    src = resolve_device_path(link.root_path, cast(str, message[1]))
    if not src.exists() and link.preserve_file is not None:
        await link.status_response(0)
        return
    dest = resolve_device_path(link.root_path, cast(str, message[2]))
    dest.parent.mkdir(parents=True, exist_ok=True)
    is_dir = src.is_dir()
    if is_dir:
        shutil.copytree(src, dest, dirs_exist_ok=True)
    else:
        shutil.copy(src, dest)
    link._copy_discarded_files(Path(cast(str, message[1])), Path(cast(str, message[2])), is_dir=is_dir)
    if link.post_file_receive is not None:
        link.post_file_receive(cast(str, message[2]), cast(str, message[1]))
    await link.status_response(0)


def remove_tree(path):
    """Removes a folder this adapter wrote, read-only entries included."""
    def writable_then_retry(function, name, _error):
        # Deleting an entry needs write access to the folder holding it.
        # 0o700 is for this user only, which is all deletion needs.
        try:
            os.chmod(os.path.dirname(name), 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            os.chmod(name, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
            function(name)
        except OSError:
            pass
    shutil.rmtree(path, onexc=writable_then_retry) if path.exists() else None


async def report_room_for_selective_copy(link, _message):
    """Answer DLMessageGetFreeDiskSpace with room for the selective copy, so the
    phone does not refuse a backup whose stored part fits on this computer.
    Writing still stops with insufficient_disk_space before the disk runs low."""
    actual = shutil.disk_usage(link.root_path).free
    reported = max(actual, REPORTED_FREE_SPACE)
    link._reported_free_space = reported
    await link.status_response(0, status_dict=reported)


# Session state for device notifications observed during a backup.
SESSION = {"work": None, "cancelled_on_device": False, "phase": "acquiring", "percent": None,
           "kept": 0, "discarded": 0, "receivedBytes": 0, "storedBytes": 0,
           "capturing": False, "before_prompt": None, "prompted": False}


def observe_backup_notification(_service, event):
    """Turn the phone's own backup notifications into user guidance: the
    passcode prompt appeared or closed, or the copy was cancelled on the phone."""
    from pymobiledevice3.services import mobilebackup2 as backup
    name = event.get("Name") if isinstance(event, dict) else None
    work = SESSION["work"]
    if name == backup.NP_SYNC_CANCEL_REQUEST:
        SESSION["cancelled_on_device"] = True
    elif work is not None and name == backup.NP_LOCAL_AUTH_PRESENTED:
        SESSION["prompted"] = True
        if SESSION["phase"] != "awaiting_passcode":
            SESSION["before_prompt"] = SESSION["phase"]
        phase(work, "awaiting_passcode")
    elif work is not None and name == backup.NP_LOCAL_AUTH_DISMISSED and SESSION["phase"] == "awaiting_passcode":
        # Return to whatever the phone was doing before it prompted.
        phase(work, SESSION["before_prompt"] or "acquiring")
        SESSION["before_prompt"] = None


def classify(error):
    """Map transport errors to actionable codes; None keeps the generic failure."""
    from pymobiledevice3 import exceptions as e
    if device_locked(error) or isinstance(error, e.PasswordRequiredError):
        return "device_locked"
    if isinstance(error, e.NotEnoughDiskSpaceError):
        return "insufficient_disk_space"
    if isinstance(error, e.UserDeniedPairingError):
        return "device_trust_denied"
    if isinstance(error, e.PairingDialogResponsePendingError):
        return "device_not_trusted"
    if isinstance(error, (e.ConnectionTerminatedError, e.ConnectionFailedError, e.NoDeviceConnectedError,
                          e.DeviceNotFoundError, ConnectionError, asyncio.IncompleteReadError)):
        return "device_disconnected"
    return None


# USB link speed per serial, as reported by usbmuxd ("ConnectionSpeed", bit/s).
USB_SPEEDS = {}


def record_usb_speed(original):
    def process(self, response):
        try:
            if response.get("MessageType") == "Attached":
                properties = response.get("Properties") or {}
                speed, serial = properties.get("ConnectionSpeed"), properties.get("SerialNumber")
                if (isinstance(speed, int) and not isinstance(speed, bool) and 0 < speed <= 100_000_000_000
                        and valid_id(serial)):
                    USB_SPEEDS[serial] = speed
        except AttributeError:
            pass
        return original(self, response)
    process.records_speed = True
    return process


def api():
    from pymobiledevice3 import usbmux
    if not getattr(usbmux.PlistMuxConnection._process_device_state, "records_speed", False):
        usbmux.PlistMuxConnection._process_device_state = record_usb_speed(usbmux.PlistMuxConnection._process_device_state)
    from pymobiledevice3.usbmux import list_devices
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.mobilebackup2 import Mobilebackup2Service
    from pymobiledevice3.services.device_link import DeviceLink
    DeviceLink._consume_file_transfer = stream_transfer
    DeviceLink.get_free_disk_space = report_room_for_selective_copy
    DeviceLink.copy_item = copy_item_over_existing
    Mobilebackup2Service._log_backup_notification = observe_backup_notification
    return list_devices, create_using_usbmux, Mobilebackup2Service


def preload(mode):
    """Import everything a mode uses before any deadline starts. Loading the
    adapter's libraries can take tens of seconds (on macOS each freshly
    unpacked library is checked before it loads), and that must never count
    as time the phone or the person took. Startup has its own allowance in
    the runtime."""
    loaded = api()
    if mode in ("backup", "self-check"):
        from pymobiledevice3 import exceptions  # noqa: F401
        from pymobiledevice3.services import mobilebackup2  # noqa: F401
        from pymobiledevice3.services.device_link import CODE_FILE_DATA  # noqa: F401
        from pymobiledevice3.services.pcapd import PcapdService  # noqa: F401
        diagnostics_api()
        import tarfile  # noqa: F401
    return loaded


async def listing(work):
    list_devices, connect, _ = api()
    result = []
    # USB enumeration never pairs or creates a host trust relationship.
    try:
        attached = await list_devices()
    except Exception as error:
        raise RuntimeError("ios_transport_unavailable") from error
    async def probe(device, item):
        async with await connect(serial=device.serial, connection_type="USB", autopair=False,
                                 pairing_records_cache_folder=work / "pairing", label="Enigm Scan") as client:
            item["authorized"] = bool(client.paired)
            item["needsTrust"] = not client.paired
            item["name"] = (client.display_name or "iPhone")[:80]

    async def bounded(device, item):
        # A phone that does not answer the trust check in time (locked, stale
        # or half-finished pairing) is still listed as needing trust: the scan
        # asks for "Trust" itself. Before, one silent phone made the whole
        # search time out and the iPhone never appeared.
        try:
            await asyncio.wait_for(probe(device, item), PROBE_SECONDS)
        except Exception:
            pass  # Present USB presence, never invent trust.

    checks = []
    for device in attached[:32]:
        if device.connection_type != "USB" or not valid_id(device.serial):
            continue
        item = {"id": device.serial, "platform": "ios", "authorized": False, "needsTrust": True, "name": "iPhone"}
        if device.serial in USB_SPEEDS:
            item["usbSpeed"] = USB_SPEEDS[device.serial]
        checks.append(bounded(device, item))
        result.append(item)
    await asyncio.gather(*checks)
    return result


def publish(work):
    """Atomically publish real acquisition progress for the runtime: the phase,
    the completion percentage reported by the phone, and observed counters."""
    status = {"phase": SESSION["phase"], "capturing": bool(SESSION["capturing"])}
    if SESSION["percent"] is not None:
        status["percent"] = SESSION["percent"]
    if SESSION.get("sysdiagnose") in ("generating", "ready"):
        status["sysdiagnose"] = SESSION["sysdiagnose"]
    if SESSION.get("step") in ("extracted", "diagnostics"):
        status["step"] = SESSION["step"]
    if SESSION.get("locked"):
        status["locked"] = True
    for key in ("kept", "discarded", "receivedBytes", "storedBytes"):
        status[key] = SESSION[key]
    temporary = work / "acquisition-status.tmp"
    try:
        temporary.write_text(json.dumps(status))
        temporary.replace(work / "acquisition-status.json")
    except PermissionError:
        # Windows refuses to replace a file while the app has it open. The
        # next update, a second later, writes it again.
        pass


def phase(work, value):
    SESSION["phase"] = value
    publish(work)


def on_backup_progress(value):
    """MobileBackup2 completion percentage, as reported by the phone."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value <= 100:
        SESSION["percent"] = max(float(value), SESSION["percent"] or 0.0)


def kept_length(payload):
    """How much of an IP packet the capture keeps: whole DNS messages, TLS
    handshakes (the server name) and HTTP request headers; of everything
    else, the IP and transport headers and a few bytes. Content the phone
    downloads or sends is never stored, and the file stays small."""
    version = payload[0] >> 4
    if version == 4 and len(payload) >= 20:
        header, proto = (payload[0] & 15) * 4, payload[9]
    elif version == 6 and len(payload) >= 40:
        header, proto = 40, payload[6]
    else:
        return len(payload)
    if proto == 17 and len(payload) >= header + 8:
        ports = struct.unpack(">HH", payload[header:header + 4])
        if 53 in ports:
            return len(payload)
        return min(len(payload), header + 8 + CAPTURE_TAIL)
    if proto == 6 and len(payload) >= header + 20:
        start = header + (payload[header + 12] >> 4) * 4
        data = payload[start:]
        if data[:2] == b"\x16\x03":
            return len(payload)
        if data.startswith(HTTP_METHODS):
            return min(len(payload), start + 4096)
        return min(len(payload), start + CAPTURE_TAIL)
    return min(len(payload), header + CAPTURE_TAIL)


async def capture_network(client, work, ready=None, copied=None):
    """Observe the phone's own traffic through pcapd: at least NETWORK_SECONDS
    and, while the copy still runs (until `copied` is set), up to
    NETWORK_MAX_SECONDS.

    Runs alongside the backup: pcapd and MobileBackup2 are separate services.
    `ready` is set once pcapd has been started (or failed to start), so the
    caller can start the backup without interleaving lockdown requests. If the
    phone ends the capture early, it is started again (up to CAPTURE_RESTARTS
    times) and the time observed adds up. The result, with the reason it
    ended, is always written to network-status.json, also when cancelled;
    "completed" only when at least NETWORK_SECONDS were observed."""
    from pymobiledevice3.services.pcapd import PcapdService
    loop = asyncio.get_running_loop()
    target = work / "device-network.pcap"
    size = 24
    packets = 0
    observed = 0.0
    restarts = 0
    began = False
    reason = "not_started"

    def finished():
        return observed >= NETWORK_MAX_SECONDS or (
            observed >= NETWORK_SECONDS and (copied is None or copied.is_set()))

    async def pump(capture, output):
        nonlocal size, packets
        async for packet in capture.watch(packets_count=-1):
            # watch() supplies an Ethernet envelope, including for cellular.
            payload = packet.data[14:]
            if not payload or payload[0] >> 4 not in (4, 6):
                continue
            if len(payload) > 65535 or not 0 <= packet.microseconds < 1000000:
                continue
            kept = kept_length(payload)
            if size + 16 + kept > CAPTURE_LIMIT_BYTES:
                return "size_limit"
            output.write(struct.pack("<IIII", packet.seconds, packet.microseconds, kept, len(payload)))
            output.write(payload[:kept])
            size += 16 + kept
            packets += 1
        return "stream_ended"

    def record(why):
        complete = observed >= NETWORK_SECONDS and why in ("duration_reached", "size_limit")
        result = {"status": "completed" if complete else "partial", "reason": why,
                  "durationSeconds": observed, "minimumSeconds": NETWORK_SECONDS,
                  "packets": packets, "restarts": restarts}
        (work / "network-status.json").write_text(json.dumps(result))
        SESSION["capturing"] = False
        publish(work)
        return result

    try:
        with target.open("xb") as output:
            output.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
            while True:
                stop = False
                session = None
                try:
                    async with PcapdService(client) as capture:
                        if ready is not None:
                            ready.set()
                        began = True
                        session = loop.time()
                        SESSION["capturing"] = True
                        publish(work)
                        task = asyncio.create_task(pump(capture, output))
                        try:
                            while True:
                                if task.done():
                                    reason = task.result()
                                    stop = reason == "size_limit"
                                    break
                                now = observed + loop.time() - session
                                if now >= NETWORK_MAX_SECONDS or (
                                        now >= NETWORK_SECONDS and (copied is None or copied.is_set())):
                                    reason, stop = "duration_reached", True
                                    break
                                await asyncio.sleep(0.05)
                        finally:
                            if not task.done():
                                task.cancel()
                            await asyncio.gather(task, return_exceptions=True)
                except Exception:
                    reason = "interrupted" if began else "not_started"
                finally:
                    if session is not None:
                        observed += loop.time() - session
                    if ready is not None:
                        ready.set()
                if stop or finished() or restarts >= CAPTURE_RESTARTS:
                    break
                # The phone ended the capture early: start it again.
                restarts += 1
                SESSION["capturing"] = False
                publish(work)
                await asyncio.sleep(CAPTURE_RESTART_PAUSE)
    except asyncio.CancelledError:
        record("interrupted")
        raise
    return record(reason)


def device_locked(error):
    """The phone refused the backup because it was locked or its passcode prompt
    was not answered in time (MobileBackup2 MBErrorDomain/208)."""
    text = str(error)
    return "MBErrorDomain/208" in text or "'ErrorCode': 208" in text


MEDIA_EXTENSIONS = frozenset({".jpg", ".jpeg", ".heic", ".heif", ".png", ".gif", ".mov", ".mp4", ".m4v", ".avi", ".dng"})


def keep_forensic_file(item):
    # Only omit known personal-library payloads. Keep databases, sidecars,
    # message attachments, app data, executables and unknown/opaque paths.
    name = (item.device_name or "").replace("\\", "/").lower()
    if Path(name).suffix not in MEDIA_EXTENSIONS:
        return True
    library = any(part in name for part in ("/media/dcim/", "mediadomain/dcim/", "mediadomain-dcim/", "/photodata/thumbnails/"))
    return not library


# Diagnostics read after the backup, next to the evidence (never inside it).
DIAGNOSTICS = "ios-diagnostics"
CRASH_LIMITS = {"files": 3000, "file_bytes": 4 * 1024 ** 2, "total_bytes": 160 * 1024 ** 2}
SYSDIAGNOSE_DIR = "DiagnosticLogs/sysdiagnose"
SYSDIAGNOSE_MAX_BYTES = 8 * 1024 ** 3
SYSDIAGNOSE_WAIT_SECONDS = 10 * 60
# Every limit below is far above what a real sysdiagnose holds (0.3 to 2 GB
# on iOS 26), because reaching one loses the whole deep check: what is only
# read past costs time, not memory, and what is kept is bounded on its own.
# Extraction has its own, much smaller resource envelope than acquisition. The
# archive is supplied by the phone, so compressed size alone is not a bound on
# the work required to inspect it.
SYSDIAGNOSE_EXTRACT_SECONDS = 60 * 60
SYSDIAGNOSE_EXTRACT_MEMORY = 1024 ** 3
SYSDIAGNOSE_MAX_EXPANDED_BYTES = 128 * 1024 ** 3
SYSDIAGNOSE_MAX_MEMBERS = 2_000_000
SYSDIAGNOSE_MAX_METADATA_BYTES = 1024 ** 3
SYSDIAGNOSE_MAX_MEMBER_METADATA_BYTES = 8 * 1024 ** 2
# Pieces of one sparse member's map: far more than any real log has, a few
# megabytes at most.
SYSDIAGNOSE_MAX_SPARSE = 65536
SYSDIAGNOSE_MAX_COMPRESSION_RATIO = 1000
SYSDIAGNOSE_RATIO_MIN_COMPRESSED = 1024 ** 2
SYSDIAGNOSE_STREAM_BUFFER = 1024
SHUTDOWN_LOG_MAX_BYTES = 16 * 1024 ** 2
# Files at the top of the sysdiagnose kept for the integrity checks, each
# within its limit: the processes running when it was created (`ps.txt`), how
# each was signed (`taskinfo.txt`), the code each had loaded and was running
# (`spindump-nosymbols.txt`) and how the system volume was mounted
# (`mount.txt`). They name programs and libraries, never personal content.
TOP_LEVEL_FILES = {
    "ps.txt": 8 * 1024 ** 2,
    "taskinfo.txt": 128 * 1024 ** 2,
    "spindump-nosymbols.txt": 128 * 1024 ** 2,
    "mount.txt": 1024 ** 2,
}
# A failed service start can leave pymobiledevice3 waiting forever: every
# diagnostic step is bounded so it can only reduce coverage.
CRASH_STEP_SECONDS = 10 * 60
SYSDIAGNOSE_STEP_SECONDS = 60 * 60


def diagnostics_api():
    from pymobiledevice3.services.crash_reports import CrashReportsManager
    return CrashReportsManager


def crash_report_kept(path):
    """Crash and hang reports only: no analytics or usage logs, no sysdiagnose
    archives, no other device data."""
    name = path.rsplit("/", 1)[-1]
    lower = path.lower()
    return (name.endswith((".ips", ".crash")) and not name.startswith(("Analytics", "log-aggregated", "SiriSearchFeedback"))
            and "/sysdiagnose/" not in lower and not lower.startswith("diagnosticlogs/sysdiagnose")
            and ".." not in path.split("/") and len(path) < 400)


def safe_relative(path):
    parts = [part for part in path.replace("\\", "/").split("/") if part not in ("", ".")]
    if not parts or ".." in parts or any(len(part) > 200 for part in parts):
        return None
    return Path(*[re.sub(r"[^A-Za-z0-9._+-]", "_", part) for part in parts])


async def read_file(afc, path, destination, limit):
    """Stream a device file to disk in 1 MiB chunks, stopping at `limit`."""
    handle = await afc.fopen(path)
    written = 0
    try:
        with destination.open("wb") as out:
            while True:
                chunk = await afc.fread(handle, 1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > limit:
                    raise ValueError("diagnostic_file_too_large")
                if shutil.disk_usage(destination.parent).free < MIN_FREE_SPACE:
                    raise ValueError("insufficient_disk_space")
                out.write(chunk)
    finally:
        await afc.fclose(handle)
    return written


LOGARCHIVE = "/system_logs.logarchive/"
LOGARCHIVE_MAX_BYTES = 8 * 1024 ** 3
LOGARCHIVE_MAX_FILES = 20000


def logarchive_path(name):
    """The path inside system_logs.logarchive of an archive member, or None.
    Member names are untrusted: only plain names, never `..` or absolute."""
    at = name.find(LOGARCHIVE)
    if at < 0:
        return None
    parts = name[at + len(LOGARCHIVE):].split("/")
    ok = all(p and p not in (".", "..") and len(p) <= 255
             and all(c.isalnum() or c in "._-" for c in p) for p in parts)
    # `Extra/` holds shutdown.log and other reports, read on their own: not
    # part of the log the analysis reads (and a streamed member is read once).
    return parts if ok and len(parts) <= 6 and parts[0] != "Extra" else None


# iOS 27 names the shutdown log `shutdown.0.log`, with older ones numbered
# after it; earlier versions write `shutdown.log`.
SHUTDOWN_LOG_NAME = re.compile(r"/Extra/shutdown(\.\d{1,3})?\.log$")


def _copy_member(source, out, limit, check_budget):
    """Copy at most `limit` bytes, checking archive work after every chunk."""
    written = 0
    last = b""
    while written < limit:
        data = source.read(min(1024 * 1024, limit - written))
        if not data:
            break
        out.write(data)
        written += len(data)
        last = data[-1:]
        check_budget()
    return written, last


def _drain_member(source, check_budget):
    """Consume an unselected body in bounded chunks so work checks still run."""
    while source.read(1024 * 1024):
        check_budget()


def _append_shutdown_log(tar, member, destination, kept, check_budget):
    """Every numbered log is kept, one after the other, within the limit:
    each reboot record ends its own block of processes. Returns the new total."""
    with tar.extractfile(member) as source, open(destination, "ab") as out:
        written, last = _copy_member(source, out, SHUTDOWN_LOG_MAX_BYTES - kept, check_budget)
        if written and last != b"\n" and kept + written < SHUTDOWN_LOG_MAX_BYTES:
            out.write(b"\n")
            written += 1
        _drain_member(source, check_budget)
    return kept + written


def _keep_top_level(tar, member, name, folder, check_budget):
    """One of TOP_LEVEL_FILES, written under its own name, never the member's."""
    if name.count("/") != 1:
        return False
    base = name.rsplit("/", 1)[1]
    limit = TOP_LEVEL_FILES.get(base)
    target = folder / base
    if limit is None or member.size > limit or target.exists():
        return False
    with tar.extractfile(member) as source, open(target, "wb") as out:
        written, _ = _copy_member(source, out, limit, check_budget)
        if written != member.size:
            raise ValueError("sysdiagnose_truncated_member")
    return True


def _copy_logarchive(tar, member, parts, logarchive, copied, check_budget):
    """Copies one file of the system log within the limits; records a
    truncated copy when a limit is reached."""
    if copied["files"] >= LOGARCHIVE_MAX_FILES or copied["bytes"] + member.size > LOGARCHIVE_MAX_BYTES \
            or shutil.disk_usage(logarchive.parent).free < member.size + 2 * MIN_FREE_SPACE:
        copied["status"] = "truncated"
        with tar.extractfile(member) as source:
            _drain_member(source, check_budget)
        return
    target = logarchive.joinpath(*parts)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tar.extractfile(member) as source, open(target, "wb") as out:
        written, _ = _copy_member(source, out, member.size, check_budget)
        if written != member.size:
            raise ValueError("sysdiagnose_truncated_member")
    copied["files"] += 1
    copied["bytes"] += member.size
    if copied["status"] == "absent":
        copied["status"] = "completed"


def _member_metadata_size(member):
    """Bound decoded tar metadata as well as the number of archive headers."""
    fields = (member.name, member.linkname, member.uname, member.gname)
    if any(not isinstance(value, str) for value in fields) or len(member.pax_headers) > 128:
        raise ValueError("sysdiagnose_metadata_limit")
    size = 512 + sum(len(value) for value in fields)
    for key, value in member.pax_headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("sysdiagnose_metadata_limit")
        size += len(key) + len(value)
    if size > SYSDIAGNOSE_MAX_MEMBER_METADATA_BYTES:
        raise ValueError("sysdiagnose_metadata_limit")
    return size


def _check_archive_budget(tar, compressed, started):
    """Account for data already returned or decompressed into tar's buffer."""
    stream = tar.fileobj
    expanded = stream.tell() + len(getattr(stream, "dbuf", b""))
    if expanded > SYSDIAGNOSE_MAX_EXPANDED_BYTES:
        raise ValueError("sysdiagnose_expanded_limit")
    consumed = compressed.tell()
    if consumed >= SYSDIAGNOSE_RATIO_MIN_COMPRESSED \
            and expanded > consumed * SYSDIAGNOSE_MAX_COMPRESSION_RATIO:
        raise ValueError("sysdiagnose_compression_ratio")
    if time.monotonic() - started > SYSDIAGNOSE_EXTRACT_SECONDS:
        raise TimeoutError("sysdiagnose_extraction_timeout")


def extract_shutdown_log(archive, destination, top_level=None, logarchive=None):
    """Read only the shutdown log from a sysdiagnose archive, streaming, and,
    when `top_level` (a folder) is given, the TOP_LEVEL_FILES at the top of the
    archive, each under its own name. When `logarchive` is given, the system
    log (`system_logs.logarchive`) is copied there too, for the analysis to
    read which programs ran, within LOGARCHIVE_MAX_BYTES. Nothing else is
    kept. Member names are untrusted and never used as paths as they are.
    Returns whether the shutdown log was found and what was copied of the
    system log."""
    import tarfile
    if archive.stat().st_size > SYSDIAGNOSE_MAX_BYTES:
        raise ValueError("diagnostic_file_too_large")
    found = False
    kept = 0
    copied = {"status": "absent", "files": 0, "bytes": 0}
    members = _MemberBudget()
    started = time.monotonic()
    with archive.open("rb") as compressed, \
            tarfile.open(fileobj=compressed, mode="r|gz", bufsize=SYSDIAGNOSE_STREAM_BUFFER,
                         tarinfo=_bounded_tarinfo()) as tar:
        def check_budget():
            _check_archive_budget(tar, compressed, started)
        check_budget()
        for member in tar:
            members.admit(member)
            check_budget()
            if member.isfile():
                kept, shutdown = _extract_member(tar, member, destination, kept, top_level,
                                                 logarchive, copied, check_budget)
                found = found or shutdown
            check_budget()
        check_budget()
    return found, copied


def _refuse_metadata():
    raise ValueError("sysdiagnose_metadata_limit")


def _check_metadata_size(size):
    if size > SYSDIAGNOSE_MAX_MEMBER_METADATA_BYTES:
        _refuse_metadata()


def _check_global_pax(headers):
    """Global PAX headers apply to every later member: keep them small too."""
    if len(headers) > 128 or sum(len(k) + len(v) for k, v in headers.items()) \
            > SYSDIAGNOSE_MAX_MEMBER_METADATA_BYTES:
        _refuse_metadata()


def _sparse_extension_pieces(tarfile, archive, structs, isextended):
    """The old GNU sparse map's extension blocks, as tarfile reads them,
    within SYSDIAGNOSE_MAX_SPARSE pieces and as many blocks as those need
    (an empty block adds no piece, so blocks are counted too)."""
    blocks = 0
    while isextended:
        blocks += 1
        if len(structs) > SYSDIAGNOSE_MAX_SPARSE or blocks > SYSDIAGNOSE_MAX_SPARSE // 21 + 1:
            _refuse_metadata()
        buf = archive.fileobj.read(tarfile.BLOCKSIZE)
        for pos in range(0, 21 * 24, 24):
            try:
                offset = tarfile.nti(buf[pos:pos + 12])
                numbytes = tarfile.nti(buf[pos + 12:pos + 24])
            except ValueError:
                break
            if offset and numbytes:
                structs.append((offset, numbytes))
        isextended = bool(buf[504])
    return structs


def _sparse_map_10(tarfile, archive):
    """GNU sparse 1.0's map (a count, then that many pairs of numbers, one per
    line), as tarfile reads it, within SYSDIAGNOSE_MAX_SPARSE pieces."""
    buf = archive.fileobj.read(tarfile.BLOCKSIZE)
    fields, buf = buf.split(b"\n", 1)
    fields = int(fields)
    if not 0 <= fields <= SYSDIAGNOSE_MAX_SPARSE:
        _refuse_metadata()
    numbers = []
    # Each number takes at most 21 bytes and its newline.
    budget, read = fields * 2 * 22 + tarfile.BLOCKSIZE, tarfile.BLOCKSIZE
    while len(numbers) < fields * 2:
        if b"\n" not in buf:
            if read > budget:
                _refuse_metadata()
            buf += archive.fileobj.read(tarfile.BLOCKSIZE)
            read += tarfile.BLOCKSIZE
        number, buf = buf.split(b"\n", 1)
        numbers.append(int(number))
    return numbers


def _bounded_tarinfo():
    """A TarInfo whose extended headers (PAX, GNU long names) are refused
    past SYSDIAGNOSE_MAX_MEMBER_METADATA_BYTES before they are read, and whose
    sparse maps (old GNU form, GNU 1.0 inside PAX) are read within
    SYSDIAGNOSE_MAX_SPARSE pieces: tarfile reads each one whole into memory,
    before any member reaches the checks above. Sparse members are kept,
    since libarchive may write sparse logs."""
    import tarfile

    class BoundedTarInfo(tarfile.TarInfo):
        def _proc_pax(self, archive):
            _check_metadata_size(self.size)
            member = super()._proc_pax(archive)
            _check_global_pax(archive.pax_headers)
            return member

        def _proc_gnulong(self, archive):
            _check_metadata_size(self.size)
            return super()._proc_gnulong(archive)

        def _proc_sparse(self, archive):
            structs, isextended, origsize = self._sparse_structs
            del self._sparse_structs
            self.sparse = _sparse_extension_pieces(tarfile, archive, structs, isextended)
            self.offset_data = archive.fileobj.tell()
            archive.offset = self.offset_data + self._block(self.size)
            self.size = origsize
            return self

        def _proc_gnusparse_10(self, next, _pax_headers, archive):
            numbers = _sparse_map_10(tarfile, archive)
            next.offset_data = archive.fileobj.tell()
            next.sparse = list(zip(numbers[::2], numbers[1::2]))

    return BoundedTarInfo


class _MemberBudget:
    """How many members an archive declares, their sizes and metadata."""

    def __init__(self):
        self.members = self.declared = self.metadata = 0

    def admit(self, member):
        self.members += 1
        self.declared += member.size
        self.metadata += _member_metadata_size(member)
        if self.members > SYSDIAGNOSE_MAX_MEMBERS:
            raise ValueError("sysdiagnose_member_limit")
        if member.size < 0 or self.declared > SYSDIAGNOSE_MAX_EXPANDED_BYTES:
            raise ValueError("sysdiagnose_expanded_limit")
        if self.metadata > SYSDIAGNOSE_MAX_METADATA_BYTES:
            raise ValueError("sysdiagnose_metadata_limit")


def _extract_member(tar, member, destination, kept, top_level, logarchive, copied, check_budget):
    """Keep one regular file of the archive where it belongs, or read past it.
    Returns the shutdown log bytes kept so far and whether this was one."""
    name = member.name.replace("\\", "/")
    if SHUTDOWN_LOG_NAME.search(name) and kept < SHUTDOWN_LOG_MAX_BYTES:
        return _append_shutdown_log(tar, member, destination, kept, check_budget), True
    if logarchive is not None and (parts := logarchive_path(name)) is not None:
        _copy_logarchive(tar, member, parts, logarchive, copied, check_budget)
    elif top_level is None or not _keep_top_level(tar, member, name, top_level, check_budget):
        with tar.extractfile(member) as source:
            _drain_member(source, check_budget)
    return kept, False


_EXTRACTION_JOB = None


def _limit_extraction_memory():
    """Apply a hard address-space/process-memory limit inside the worker."""
    global _EXTRACTION_JOB
    if os.name == "posix":
        import resource
        hard = resource.getrlimit(resource.RLIMIT_AS)[1]
        limit = SYSDIAGNOSE_EXTRACT_MEMORY if hard == resource.RLIM_INFINITY \
            else min(hard, SYSDIAGNOSE_EXTRACT_MEMORY)
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        return
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in
                        ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")]
        class BasicLimits(ctypes.Structure):
            _fields_ = [("process_time", ctypes.c_longlong), ("job_time", ctypes.c_longlong),
                        ("flags", wintypes.DWORD), ("min_working_set", ctypes.c_size_t),
                        ("max_working_set", ctypes.c_size_t), ("active_processes", wintypes.DWORD),
                        ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD),
                        ("scheduling", wintypes.DWORD)]
        class ExtendedLimits(ctypes.Structure):
            _fields_ = [("basic", BasicLimits), ("io", IoCounters),
                        ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                        ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t)]
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateJobObjectW.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p)
        kernel.CreateJobObjectW.restype = wintypes.HANDLE
        kernel.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
        kernel.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel.CreateJobObjectW(None, None)
        limits = ExtendedLimits()
        limits.basic.flags = 0x00000100  # JOB_OBJECT_LIMIT_PROCESS_MEMORY
        limits.process_memory = SYSDIAGNOSE_EXTRACT_MEMORY
        if not handle or not kernel.SetInformationJobObject(handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)) \
                or not kernel.AssignProcessToJobObject(handle, kernel.GetCurrentProcess()):
            if handle:
                kernel.CloseHandle(handle)
            raise OSError(ctypes.get_last_error(), "sysdiagnose_memory_limit_failed")
        _EXTRACTION_JOB = handle  # keep the limiting job alive through worker exit
        return
    raise OSError("sysdiagnose_memory_limit_unsupported")


def _extraction_command():
    command = [sys.executable]
    if not getattr(sys, "frozen", False):
        command.append(str(Path(__file__).resolve()))
    return [*command, "_extract-sysdiagnose"]


async def extract_shutdown_log_supervised(root):
    """Extract in a disposable worker and retain output only after success."""
    stage = root / "sysdiagnose-extracted.partial"
    remove_tree(stage)
    stage.mkdir(mode=0o700)
    try:
        process = await asyncio.create_subprocess_exec(
            *_extraction_command(), cwd=root, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    except BaseException:
        remove_tree(stage)
        raise
    try:
        output, _ = await asyncio.wait_for(process.communicate(), SYSDIAGNOSE_EXTRACT_SECONDS)
    except BaseException:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await process.wait()
        remove_tree(stage)
        raise
    if process.returncode != 0:
        remove_tree(stage)
        raise ValueError("sysdiagnose_extraction_failed")
    try:
        result = json.loads(output)
        found, copied = result["found"], result["copied"]
        if set(result) != {"found", "copied"} or not isinstance(found, bool) \
                or set(copied) != {"status", "files", "bytes"} \
                or copied["status"] not in {"absent", "completed", "truncated"} \
                or not isinstance(copied["files"], int) or not isinstance(copied["bytes"], int) \
                or not 0 <= copied["files"] <= LOGARCHIVE_MAX_FILES \
                or not 0 <= copied["bytes"] <= LOGARCHIVE_MAX_BYTES:
            raise ValueError("sysdiagnose_extraction_failed")
        for name in (*TOP_LEVEL_FILES, "shutdown.log", "logarchive"):
            source = stage / name
            if source.exists():
                source.replace(root / name)
        return found, copied
    except (KeyError, TypeError, ValueError) as error:  # JSONDecodeError is a ValueError
        raise ValueError("sysdiagnose_extraction_failed") from error
    finally:
        remove_tree(stage)


def is_sysdiagnose(name):
    """A finished sysdiagnose archive in the phone's folder."""
    return name.startswith("sysdiagnose_") and name.endswith(".tar.gz")


async def missing_folder(afc, path):
    """Whether a folder is not on the phone: one of the folders above it was
    read and does not hold it."""
    above = "/"
    for part in path.split("/"):
        if part not in await afc.listdir(above):
            return True
        above = f"{above.rstrip('/')}/{part}"
    return False


async def sysdiagnose_names(afc):
    """What the phone's folder of sysdiagnoses holds. It appears with the
    first one, so a missing folder is an empty one. Any other error says
    nothing about what is there, and is raised."""
    from pymobiledevice3.exceptions import AfcException, AfcFileNotFoundError
    try:
        names = set(await afc.listdir(SYSDIAGNOSE_DIR))
    except AfcFileNotFoundError:
        names = set()
    except AfcException:
        # iOS answers with a reading error for some paths that do not exist:
        # the folders above tell which it was.
        if not await missing_folder(afc, SYSDIAGNOSE_DIR):
            raise
        names = set()
    if SESSION.get("earlier") is None:
        # The archives that cannot be the one this scan asks for.
        SESSION["earlier"] = {name for name in names if is_sysdiagnose(name)}
    return names


async def newest_sysdiagnose(afc, deadline):
    """The newest finished sysdiagnose archive, waiting for one the owner is
    generating (an `IN_PROGRESS_` entry) until `deadline`."""
    loop = asyncio.get_running_loop()
    while True:
        names = await sysdiagnose_names(afc)
        generating = any(name.startswith("IN_PROGRESS_") for name in names)
        if generating and SESSION.get("work") is not None:
            # The copy is done; the web keeps showing that the phone is
            # finishing the sysdiagnose instead of looking stuck.
            SESSION["sysdiagnose"] = "generating"
            publish(SESSION["work"])
        finished = []
        for name in names:
            if is_sysdiagnose(name) and safe_relative(name) is not None:
                info = await afc.stat(f"{SYSDIAGNOSE_DIR}/{name}")
                finished.append((info["st_mtime"], name, info["st_size"]))
        if not generating or loop.time() >= deadline:
            return (max(finished) if finished else None), generating
        await asyncio.sleep(10)


WATCH_SECONDS = 5


async def watch_sysdiagnose(afc):
    """During the copy, notice when the owner starts a sysdiagnose on the
    phone ("generating") and when it is finished ("ready"), so the web can
    confirm the buttons were pressed correctly. One still being prepared when
    the copy starts counts as started; finished archives count only when they
    appear after the first look at the folder. A look that fails is repeated."""
    baseline = None
    while True:
        try:
            names = await sysdiagnose_names(afc)
        except Exception:
            await asyncio.sleep(WATCH_SECONDS)
            continue
        if baseline is None:
            # The app asks for it before the scan, so it is usually
            # being prepared already when the copy starts: say so at once. Its
            # finished archive is still new and confirms it below.
            new = {name for name in names if name.startswith("IN_PROGRESS_")}
            baseline = names
        else:
            new = names - baseline
        if any(is_sysdiagnose(name) for name in new):
            SESSION["sysdiagnose"] = "ready"
            return
        if any(name.startswith("IN_PROGRESS_") for name in new):
            SESSION["sysdiagnose"] = "generating"
        await asyncio.sleep(WATCH_SECONDS)


async def start_sysdiagnose_watch(client):
    """Starts the crash report service before the backup, as pcapd is: lockdown
    requests must not interleave with the backup's. Its own connection is
    then polled without lockdown traffic."""
    manager = diagnostics_api()(client)
    try:
        await asyncio.wait_for(manager.afc.connect(), 10)
    except BaseException:
        try:
            await asyncio.wait_for(manager.aclose(), 5)
        except Exception:
            pass
        raise
    return manager, asyncio.create_task(watch_sysdiagnose(manager.afc))


# Before the copy, how long the owner has to start the deep check, how often
# the phone is asked, and how long its confirmation stays on screen.
DEEP_WAIT_SECONDS = 5 * 60
DEEP_POLL_SECONDS = 2
DEEP_CONFIRM_SECONDS = 3
# Written by the runtime when the owner continues without the deep check.
DEEP_SKIP = "skip-deep-check"
# Written by the runtime when the owner presses Start after preparing the
# deep check in advance: "network" or "no-network".
START_COPY = "start-copy"
START_POLL_SECONDS = 0.5
COPY_CHOICES = ("network", "no-network")


async def connect_unlocked(client, work, stop):
    """The phone's diagnostic files can only be listed while it is unlocked,
    and an iPhone locks itself while the person reaches for the buttons. Wait
    for it, telling the app (`locked` in the status) so it can ask the person
    to unlock it, until `stop()` is true; returns None then."""
    from pymobiledevice3 import exceptions as e
    while True:
        manager = diagnostics_api()(client)
        try:
            await asyncio.wait_for(manager.afc.connect(), 10)
        except e.PasswordRequiredError:
            if not SESSION.get("locked"):
                SESSION["locked"] = True
                publish(work)
            if stop():
                # The copy goes on without the deep check: no longer waiting.
                SESSION["locked"] = False
                publish(work)
                return None
            await asyncio.sleep(DEEP_POLL_SECONDS)
            continue
        if SESSION.get("locked"):
            SESSION["locked"] = False
            publish(work)
        return manager


async def wait_for_deep_check(client, work, limit=DEEP_WAIT_SECONDS, until=None):
    """With the deep check chosen, hold the copy until the phone is preparing
    a sysdiagnose (the owner pressed the three buttons): it is started after
    Trust and before the passcode prompt, which the side button would close.
    Ends when the phone confirms it, when the owner continues without it, or
    after `limit` (None: no limit, while the owner prepares it in advance),
    or once `until()` is true; it never fails the scan. One that was asked for
    and never seen is a gap of the scan, unless the person gave it up."""
    phase(work, "deep_wait")
    loop = asyncio.get_running_loop()
    deadline = None if limit is None else loop.time() + limit
    manager = None
    def given_up():
        return (work / DEEP_SKIP).exists() or (until is not None and until())
    def stop():
        return (deadline is not None and loop.time() >= deadline) or given_up()
    try:
        manager = await connect_unlocked(client, work, stop)
        if manager is None:
            return False
        baseline = None
        # The phone's folder and the app's choice file have no event to wait on.
        while not stop():  # NOSONAR
            try:
                names = await sysdiagnose_names(manager.afc)
            except Exception:
                # Nothing is known of the folder: it is asked again.
                await asyncio.sleep(DEEP_POLL_SECONDS)
                continue
            # The first look says which archives were there before.
            baseline = names if baseline is None else baseline
            # One being prepared counts even if it was started before Start.
            if any(name.startswith("IN_PROGRESS_") for name in names):
                SESSION["sysdiagnose"] = "generating"
            elif any(is_sysdiagnose(name) for name in names - baseline):
                SESSION["sysdiagnose"] = "ready"
            if SESSION.get("sysdiagnose"):
                publish(work)
                await asyncio.sleep(DEEP_CONFIRM_SECONDS)
                return True
            await asyncio.sleep(DEEP_POLL_SECONDS)
        return False
    except Exception:
        return False
    finally:
        SESSION["deep_missed"] = not SESSION.get("sysdiagnose") and not given_up()
        if manager is not None:
            try:
                await asyncio.wait_for(manager.aclose(), 5)
            except Exception:
                pass


def start_choice(work):
    """What the app last asked of a held session: "hold", "deep", or to copy
    ("network" or "no-network"). The app replaces the file whole."""
    try:
        return (work / START_COPY).read_text(encoding="ascii", errors="ignore").strip()
    except OSError:
        return "hold"


async def wait_for_start(client, work):
    """Paired, hold the copy until the owner presses Start on the ready step.
    Meanwhile the owner can choose the deep check: the phone is then asked
    for it, with no time limit, and Start waits for its confirmation.
    Returns whether to observe the phone's network, chosen on that screen."""
    def chosen():
        return start_choice(work) in COPY_CHOICES
    phase(work, "trusted")
    while not chosen():
        if start_choice(work) == "deep":
            if not await wait_for_deep_check(client, work, limit=None, until=chosen):
                if not chosen():
                    raise ValueError("deep_check_failed")
                break
            phase(work, "deep_ready")
            while not chosen():
                await asyncio.sleep(START_POLL_SECONDS)
            break
        await asyncio.sleep(START_POLL_SECONDS)
    return start_choice(work) == "network"


def sysdiagnose_outcome(generating, missing, otherwise):
    """What to say of the sysdiagnose, by whether the one of this scan is
    still being made, or was expected and is not there."""
    if generating:
        return "timeout"
    return "missing" if missing else otherwise


async def collect_diagnostics(client, work, wait_seconds=SYSDIAGNOSE_WAIT_SECONDS):
    """Crash reports and the shutdown log of the newest sysdiagnose, read over
    the authorized USB connection after the backup. Best effort: a refusal or
    failure is recorded as reduced coverage and never fails the scan."""
    root = work / DIAGNOSTICS
    root.mkdir(mode=0o700, exist_ok=True)
    status = {"crashReports": {"status": "failed"}, "sysdiagnose": {"status": "failed"}}
    try:
        manager = diagnostics_api()(client)
    except Exception:
        (root / "status.json").write_text(json.dumps(status))
        return status
    try:
        try:
            # Moves pending reports into the readable folder, as Xcode does.
            await asyncio.wait_for(manager.flush(), 20)
        except Exception:
            pass
        from pymobiledevice3.exceptions import AfcException
        counts = {"files": 0, "total": 0, "skipped": 0}
        async def pull_crash_reports():
            crash_root = root / "crash"
            crash_root.mkdir(mode=0o700, exist_ok=True)
            async for path in manager.afc.dirlist("/", -1):
                path = path.lstrip("/")
                if not crash_report_kept(path):
                    continue
                relative = safe_relative(path)
                if relative is None or counts["files"] >= CRASH_LIMITS["files"] \
                        or counts["total"] >= CRASH_LIMITS["total_bytes"]:
                    counts["skipped"] += 1
                    continue
                target = crash_root / relative
                try:
                    info = await manager.afc.stat(path)
                    if info.get("st_ifmt") != "S_IFREG" or info["st_size"] > CRASH_LIMITS["file_bytes"]:
                        counts["skipped"] += 1
                        continue
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    counts["total"] += await read_file(manager.afc, path, target, CRASH_LIMITS["file_bytes"])
                except AfcException:
                    # The phone moves and deletes reports while they are
                    # read: one it no longer has does not lose the others.
                    target.unlink(missing_ok=True)
                    counts["skipped"] += 1
                    continue
                counts["files"] += 1
        try:
            await asyncio.wait_for(pull_crash_reports(), CRASH_STEP_SECONDS)
            status["crashReports"] = {"status": "completed", "files": counts["files"], "bytes": counts["total"],
                                      "skipped": counts["skipped"]}
        except BaseException as error:
            if isinstance(error, asyncio.CancelledError) and not isinstance(error, TimeoutError):
                raise
            status["crashReports"] = {"status": "failed", "files": counts["files"], "error": type(error).__name__[:60]}
        try:
            loop = asyncio.get_running_loop()
            newest, generating = await asyncio.wait_for(
                newest_sysdiagnose(manager.afc, loop.time() + wait_seconds), wait_seconds + 60)
            # The phone was seen making one for this scan, or was asked to.
            expected = SESSION.get("sysdiagnose") or SESSION.get("deep_missed")
            if newest is None:
                status["sysdiagnose"] = {"status": sysdiagnose_outcome(generating, expected, "absent")}
            else:
                modified, name, size = newest
                seconds = modified.timestamp() if hasattr(modified, "timestamp") else float(modified)
                if seconds > 1e12:  # nanoseconds
                    seconds /= 1e9
                entry = {"archive": name[:200], "modified": int(seconds)}
                if size > SYSDIAGNOSE_MAX_BYTES or shutil.disk_usage(work).free < size + 2 * MIN_FREE_SPACE:
                    status["sysdiagnose"] = {"status": "too_large", **entry}
                else:
                    archive = root / "sysdiagnose.partial"
                    try:
                        await asyncio.wait_for(read_file(manager.afc, f"{SYSDIAGNOSE_DIR}/{name}", archive,
                                                         SYSDIAGNOSE_MAX_BYTES), SYSDIAGNOSE_STEP_SECONDS)
                        found, unified = await extract_shutdown_log_supervised(root)
                    finally:
                        # The rest of the archive is never kept; the system
                        # log is deleted as soon as it has been analysed.
                        archive.unlink(missing_ok=True)
                    made = "completed" if found else "no_shutdown_log"
                    # An earlier one, read while the phone still prepares the
                    # one asked for, or when it never came, does not stand in
                    # for it.
                    missing = expected and name in (SESSION.get("earlier") or ())
                    status["sysdiagnose"] = {"status": sysdiagnose_outcome(generating, missing, made), **entry}
                    status["unifiedLog"] = unified
        except Exception as error:
            status["sysdiagnose"] = {"status": "timeout" if isinstance(error, TimeoutError) else "failed",
                                     "error": type(error).__name__[:60]}
    finally:
        try:
            await asyncio.wait_for(manager.aclose(), 10)
        except Exception:
            pass
    (root / "status.json").write_text(json.dumps(status))
    return status


async def copy_once(client, backup_api, work, output, password_supplied, capture):
    """One MobileBackup2 copy into `output`; returns how many personal media
    files were left out. Raises ValueError with an actionable code."""
    async with backup_api(client) as backup:
        if await backup.get_will_encrypt() and not password_supplied:
            raise ValueError("backup_password_required")
        phase(work, "acquiring")
        # A retried copy starts from an empty folder (see acquire()); were
        # anything left of the first attempt, the new copy writes over it.
        output.mkdir(mode=0o700, exist_ok=True)
        excluded = 0
        def select_file(item):
            nonlocal excluded
            keep = keep_forensic_file(item)
            if not keep: excluded += 1
            SESSION["kept" if keep else "discarded"] += 1
            return keep
        reserve = max(MIN_FREE_SPACE, min(shutil.disk_usage(work).free // 20, 2 * 1024 ** 3))
        def check_budget():
            if shutil.disk_usage(work).free < reserve:
                raise ValueError("insufficient_disk_space")
        async def budget():
            while True:
                check_budget()
                publish(work)  # once per second: bounded progress updates
                await asyncio.sleep(1)
        check_budget()
        # The copy starts right away so the phone asks for "Trust" and its
        # passcode in the first seconds; the network observation runs in
        # parallel. pcapd is started first because lockdown requests from
        # both services must not interleave on the shared connection.
        network = None
        # Set when the copy ends: the observation may stop once it has also
        # lasted NETWORK_SECONDS.
        copied = asyncio.Event()
        if capture:
            ready = asyncio.Event()
            network = asyncio.create_task(capture_network(client, work, ready, copied))
            try:
                await asyncio.wait_for(ready.wait(), CAPTURE_START_SECONDS)
            except TimeoutError:
                network.cancel()
                await asyncio.gather(network, return_exceptions=True)
        watch = watcher = None
        try:
            watch, watcher = await start_sysdiagnose_watch(client)
        except Exception:
            pass  # the copy and the later diagnostics work without it
        task = asyncio.create_task(backup.backup(full=True, backup_directory=output, filter_callback=select_file, patch_manifest=False,
                                                 progress_callback=on_backup_progress))
        def extracted(done):
            # The copy is out of the phone; the network may still be observed.
            if not done.cancelled() and done.exception() is None:
                SESSION["step"] = "extracted"
                publish(work)
            copied.set()
        task.add_done_callback(extracted)
        guard = asyncio.create_task(budget())
        try:
            for awaited in (task, network):
                if awaited is None:
                    continue
                # The disk guard can stop either wait; the backup's own
                # failure is raised from its task.
                done, _ = await asyncio.wait([awaited, guard], return_when=asyncio.FIRST_COMPLETED)
                for finished in done:
                    await finished
                await awaited
        except Exception as error:
            if SESSION["cancelled_on_device"]:
                raise ValueError("device_cancelled") from error
            code = classify(error)
            if code:
                raise ValueError(code) from error
            raise
        finally:
            running = [pending for pending in (task, guard, network, watcher) if pending is not None]
            for pending in running:
                if not pending.done(): pending.cancel()
            await asyncio.gather(*running, return_exceptions=True)
            if watch is not None:
                try:
                    await asyncio.wait_for(watch.aclose(), 5)
                except Exception:
                    pass
        check_budget()
    return excluded


async def acquire(serial, work, password_supplied, capture=False, deep=False, hold=False):
    if not valid_id(serial):
        raise ValueError("invalid_device")
    _, connect, backup_api = api()
    # Reuse an existing user pairing read-only. New pairing material stays in
    # memory, never enters the system's usbmuxd store, and is revoked on exit.
    client = await connect(serial=serial, connection_type="USB", autopair=False,
                           local_hostname=str(uuid.uuid4()), pairing_records_cache_folder=work / "pairing",
                           label="Enigm Scan")
    temporary_pair = not client.paired
    async def memory_only():
        """Replaces the async method that would store the pairing on disk."""
        await asyncio.sleep(0)
    SESSION.update(work=work, cancelled_on_device=False, phase="acquiring", percent=None,
                   kept=0, discarded=0, receivedBytes=0, storedBytes=0, sysdiagnose=None,
                   earlier=None, deep_missed=False, step=None)
    try:
        if temporary_pair:
            client.save_pair_record = memory_only
            # The phone shows "Trust This Computer?" and needs to be unlocked.
            phase(work, "awaiting_trust")
            try:
                await client.pair(timeout=TRUST_SECONDS)
            except Exception as error:
                raise ValueError(classify(error) or "device_not_trusted") from error
            if not await client.validate_pairing():
                raise ValueError("device_not_trusted")
        if hold:
            # Paired while searching: the copy waits for Start, and the deep
            # check, if chosen, is prepared on the same screen.
            capture = await wait_for_start(client, work)
        elif deep:
            await wait_for_deep_check(client, work)
        output = work / "ios-backup"
        excluded = 0
        attempt = 0
        while True:
            SESSION["prompted"] = False
            try:
                # A restarted copy observes the network again, so a retry
                # never leaves the observation shorter than asked.
                excluded = await copy_once(client, backup_api, work, output, password_supplied, capture)
                break
            except ValueError as error:
                # The phone showed its passcode prompt and closed it unanswered
                # (MobileBackup2 208): say so and ask again instead of ending
                # the scan. Without a prompt, 208 means a locked phone nobody
                # is attending, which a retry would not change.
                if str(error) != "device_locked" or not SESSION["prompted"]:
                    raise
                if attempt >= PASSCODE_RETRIES:
                    raise ValueError("device_passcode_timeout") from error
                attempt += 1
                remove_tree(output)
                for left in ("device-network.pcap", "network-status.json"):
                    (work / left).unlink(missing_ok=True)
                SESSION.update(percent=None, kept=0, discarded=0, receivedBytes=0, storedBytes=0,
                               before_prompt=None, step=None)
                phase(work, "passcode_retry")
                await asyncio.sleep(PASSCODE_RETRY_PAUSE)
        target = output / serial
        if not (target / "Manifest.db").is_file() or not (target / "Status.plist").is_file():
            raise ValueError("acquisition_incomplete")
        with (target / "Status.plist").open("rb") as status_file:
            state = plistlib.loads(status_file.read(1024 * 1024 + 1))
        if not isinstance(state, dict) or state.get("SnapshotState") != "finished":
            raise ValueError("acquisition_incomplete")
        (work / "acquisition-summary.json").write_text(json.dumps({
            "policy": "personal-library-media-v1", "excludedMediaFiles": excluded,
            "manifestPreserved": True,
        }))
        # Crash reports and the shutdown log, once the backup service is closed.
        if SESSION.get("sysdiagnose"):
            # The deep check: the phone may still be finishing the sysdiagnose.
            SESSION["step"] = "diagnostics"
            publish(work)
        try:
            await collect_diagnostics(client, work)
        except Exception:
            pass
        return target
    finally:
        try:
            if temporary_pair and client.pair_record:
                await asyncio.wait_for(client.unpair(), 5)
        finally:
            await client.close()


PARENT_POLL_SECONDS = 2


def parent_pid():
    """The app's process id, passed by the runtime (POSIX only).

    Windows needs no watcher: the runtime's job object already ends the
    adapter with the app, and os.kill(pid, 0) would TERMINATE the
    app there instead of probing it."""
    if os.name != "posix":
        return None
    value = os.environ.get("ENIGM_PARENT_PID", "")
    return int(value) if value.isdigit() and 1 < int(value) < 2 ** 31 else None


async def watch_parent(pid):
    """Return when the app process no longer exists."""
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            pass  # exists, owned by someone else: keep running
        await asyncio.sleep(PARENT_POLL_SECONDS)


# Written by the runtime when the scan is cancelled: the adapter then ends by
# itself, which revokes the pairing it made with the phone.
STOP = "stop-copy"
STOP_POLL_SECONDS = 0.25


async def watch_stop(work):
    """Return when the app asks the adapter to stop."""
    while True:
        if (work / STOP).exists():
            return
        await asyncio.sleep(STOP_POLL_SECONDS)


async def unless_parent_exits(operation, work):
    """Run the acquisition, but stop it when the app asks, or, if the app
    exits first (closed, crashed or killed), stop it and remove everything it
    wrote. Nobody else would clean this workspace, and the copy must not
    continue unattended."""
    pid = parent_pid()
    task = asyncio.create_task(operation)
    stop = asyncio.create_task(watch_stop(work))
    parent = asyncio.create_task(watch_parent(pid)) if pid is not None else None
    watchers = [watcher for watcher in (stop, parent) if watcher is not None]
    try:
        done, _ = await asyncio.wait([task, *watchers], return_when=asyncio.FIRST_COMPLETED)
        if task in done:
            return task.result()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        if stop in done:
            raise RuntimeError("stopped")
        shutil.rmtree(work, ignore_errors=True)
        raise RuntimeError("parent_exited")
    finally:
        if not task.done():
            # The time limit of the whole copy: it ends and cleans up too.
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        for watcher in watchers:
            watcher.cancel()
        await asyncio.gather(*watchers, return_exceptions=True)


def extraction_worker(work):
    """The separate process that unpacks the sysdiagnose into its stage."""
    try:
        _limit_extraction_memory()
    except (OSError, ValueError):
        # macOS refuses an address-space limit; the extraction still streams
        # the archive within its byte, member, ratio and time bounds, as
        # before the limit existed.
        pass
    stage = work / "sysdiagnose-extracted.partial"
    if stage.is_symlink() or not stage.is_dir():
        raise ValueError("invalid_operation")
    found, copied = extract_shutdown_log(work / "sysdiagnose.partial", stage / "shutdown.log",
                                          stage, stage / "logarchive")
    print(json.dumps({"found": found, "copied": copied}))


async def main(args):
    install_usbmux_broker()
    sys.addaudithook(usb_only)
    work = Path.cwd().resolve()
    if args == ["_extract-sysdiagnose"]:
        extraction_worker(work)
    elif args == ["self-check"]:
        preload("self-check")
        print(json.dumps({"transport": "ios-usb", "version": VERSION}))
    elif args == ["list"]:
        preload("list")
        # Marks interpreter startup separately from the bounded USB operation.
        (work / "ios-discovery-started").write_text("started")
        try:
            print(json.dumps(await asyncio.wait_for(listing(work), DISCOVERY_SECONDS)))
        except TimeoutError as error:
            raise RuntimeError("ios_discovery_timeout") from error
    elif (len(args) in (4, 5) and args[0] == "backup" and args[2] in {"encrypted", "plain"}
          and args[3] in {"network", "no-network"}
          and (len(args) == 4 or args[4] in {"deep", "hold", "no-deep"})):
        preload("backup")
        deep = len(args) == 5 and args[4] == "deep"
        hold = len(args) == 5 and args[4] == "hold"
        await asyncio.wait_for(unless_parent_exits(
            acquire(args[1], work, args[2] == "encrypted", args[3] == "network", deep, hold), work),
            BACKUP_SECONDS)
    else:
        raise ValueError("invalid_operation")


KNOWN_FAILURES = {"backup_password_required", "insufficient_disk_space", "device_not_authorized", "invalid_operation",
                  "ios_transport_unavailable", "ios_discovery_timeout", "device_locked", "device_disconnected",
                  "device_not_trusted", "device_cancelled", "device_trust_denied", "device_passcode_timeout", "acquisition_incomplete", "invalid_device",
                  "parent_exited", "stopped", "deep_check_failed"}
EXIT_CODES = {"backup_password_required": 78, "insufficient_disk_space": 79, "ios_discovery_timeout": 80, "device_locked": 81,
              "device_disconnected": 82, "device_not_trusted": 83, "device_cancelled": 84,
              "device_trust_denied": 85, "device_passcode_timeout": 86, "deep_check_failed": 87}


def failure_diagnostic(error):
    """A safe diagnostic for a failure: our own fixed code, or for anything
    unclassified only the chain of exception CLASS NAMES (never messages,
    paths, identifiers or phone data), e.g. "exc:ValueError>TimeoutError"."""
    code = str(error)
    if code in KNOWN_FAILURES:
        return code
    names, seen, current = [], set(), error
    while current is not None and len(names) < 4 and id(current) not in seen:
        seen.add(id(current))
        name = type(current).__name__
        names.append(name if re.fullmatch(r"[A-Za-z_]\w{0,47}", name, re.ASCII) else "Exception")
        current = current.__cause__ or (None if current.__suppress_context__ else current.__context__)
    return "exc:" + ">".join(names)


def report_failure(error):
    # Do not expose phone content, IDs, paths or raw upstream exceptions.
    code = str(error) if str(error) in KNOWN_FAILURES else "ios_transport_failed"
    print(code, file=sys.stderr)
    print("diagnostic:" + failure_diagnostic(error), file=sys.stderr)
    return EXIT_CODES.get(code, 1)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        asyncio.run(main(sys.argv[1:]))
    except Exception as error:
        sys.exit(report_failure(error))
