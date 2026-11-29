"""TShark discovery, interface listing and live packet capture.

Preserves the original capture_pipeline.py approach (`tshark -i <iface> -a duration:N
-w file.pcapng`) but adds: interface resolution by *name* (indices change between
boots/machines), configurable duration and BPF filter, session timestamps, graceful
Ctrl+C handling and clear permission/driver error messages.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ..utils.logging_utils import get_logger

log = get_logger("capture")

# pcapng with zero packets is just section/interface headers (~a few hundred bytes).
_EMPTY_PCAP_MAX_BYTES = 1024

_WINDOWS_CANDIDATES = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
]
_MAC_CANDIDATES = ["/Applications/Wireshark.app/Contents/MacOS/tshark"]


class TSharkNotFoundError(RuntimeError):
    pass


class CaptureError(RuntimeError):
    pass


@dataclass
class Interface:
    index: str
    device: str
    description: str

    @property
    def label(self) -> str:
        return self.description or self.device


@dataclass
class CaptureResult:
    pcap_path: Path
    interface: str
    requested_duration: int
    started_at: str
    ended_at: str
    actual_duration: float
    interrupted: bool
    file_size: int
    capture_filter: str


def find_tshark(explicit_path: str = "") -> str:
    """Locate the tshark executable: explicit setting > PATH > common install dirs."""
    if explicit_path:
        if Path(explicit_path).is_file():
            return explicit_path
        raise TSharkNotFoundError(f"NETRAT_TSHARK_PATH does not exist: {explicit_path}")
    found = shutil.which("tshark")
    if found:
        return found
    system = platform.system()
    candidates = _WINDOWS_CANDIDATES if system == "Windows" else _MAC_CANDIDATES if system == "Darwin" else []
    for c in candidates:
        if Path(c).is_file():
            return c
    raise TSharkNotFoundError(
        "tshark was not found. Install Wireshark/TShark (see README) or set NETRAT_TSHARK_PATH."
    )


_IFACE_LINE = re.compile(r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$")


def parse_interface_list(output: str) -> list[Interface]:
    interfaces = []
    for line in output.splitlines():
        m = _IFACE_LINE.match(line)
        if m:
            interfaces.append(Interface(m.group(1), m.group(2), (m.group(3) or "").strip()))
    return interfaces


def list_interfaces(tshark: str) -> list[Interface]:
    try:
        proc = subprocess.run([tshark, "-D"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CaptureError(f"Could not list interfaces with tshark: {exc}") from exc
    if proc.returncode != 0:
        raise CaptureError(_explain_tshark_error(proc.stderr) or "tshark -D failed")
    return parse_interface_list(proc.stdout)


def resolve_interface(requested: str, interfaces: list[Interface]) -> str:
    """Map a configured interface (name, description, device or index) to a tshark -i value.

    Names are preferred over numeric indices because indices are not stable. A bare
    number is still accepted for backwards compatibility with the old INTERFACE = "5".
    """
    requested = requested.strip()
    if not requested:
        raise CaptureError("No network interface configured")
    if not interfaces:  # cannot verify; pass through unchanged
        return requested
    low = requested.lower()
    for iface in interfaces:
        if low in (iface.description.lower(), iface.device.lower()):
            return iface.device
    if requested.isdigit():
        for iface in interfaces:
            if iface.index == requested:
                log.warning(
                    "Interface given as index %s (%s). Indices can change; prefer the name, "
                    "e.g. NETRAT_INTERFACE=%s", requested, iface.label, iface.label)
                return iface.device
    available = ", ".join(f"{i.index}:{i.label}" for i in interfaces)
    raise CaptureError(f"Interface {requested!r} not found. Available: {available}")


def _explain_tshark_error(stderr: str) -> str:
    text = (stderr or "").strip()
    low = text.lower()
    if "permission" in low or "operation not permitted" in low or "access is denied" in low:
        hint = (
            "Capture permission denied. On Linux add your user to the 'wireshark' group "
            "(sudo dpkg-reconfigure wireshark-common; sudo usermod -aG wireshark $USER) and "
            "log in again. On Windows ensure Npcap is installed and allows non-admin capture."
        )
        return f"{hint}\nTShark said: {text}"
    if "npcap" in low or "winpcap" in low or "no interfaces" in low:
        return f"Packet capture driver problem (install Npcap on Windows).\nTShark said: {text}"
    if "there is no device named" in low or "no such device" in low or "no such interface" in low:
        return f"Capture interface not found.\nTShark said: {text}"
    if "can't parse filter" in low or "syntax error" in low:
        return f"Invalid capture filter (NETRAT_CAPTURE_FILTER).\nTShark said: {text}"
    return text


def run_capture(
    tshark: str,
    interface: str,
    duration: int,
    pcap_path: Path,
    capture_filter: str = "",
) -> CaptureResult:
    """Capture live traffic into a unique pcapng file for this session.

    Ctrl+C stops the capture early; whatever was captured is kept and the result is
    marked `interrupted=True` so the report can say so.
    """
    if pcap_path.exists():
        raise CaptureError(f"Refusing to overwrite existing capture file: {pcap_path}")
    pcap_path.parent.mkdir(parents=True, exist_ok=True)

    cmd = [tshark, "-i", interface, "-a", f"duration:{duration}", "-w", str(pcap_path), "-q"]
    if capture_filter:
        cmd.extend(["-f", capture_filter])
    log.debug("Running: %s", " ".join(cmd))

    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    interrupted = False
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except OSError as exc:
        raise CaptureError(f"Failed to start tshark: {exc}") from exc

    try:
        _, stderr = proc.communicate(timeout=duration + 60)
    except KeyboardInterrupt:
        interrupted = True
        log.warning("Capture interrupted by user - stopping tshark and keeping captured packets")
        _stop_process(proc)
        _, stderr = proc.communicate()
    except subprocess.TimeoutExpired:
        interrupted = True
        log.warning("tshark did not stop on time - terminating it")
        _stop_process(proc)
        _, stderr = proc.communicate()

    ended = datetime.now(timezone.utc)
    elapsed = time.monotonic() - t0
    size = pcap_path.stat().st_size if pcap_path.exists() else 0

    if not interrupted and proc.returncode not in (0, None):
        raise CaptureError(_explain_tshark_error(stderr) or f"tshark exited with code {proc.returncode}")
    if size == 0:
        raise CaptureError(_explain_tshark_error(stderr) or "No capture file was written")
    if size <= _EMPTY_PCAP_MAX_BYTES:
        log.warning("Capture file is only %d bytes - it may contain no packets. Is %s the "
                    "active interface?", size, interface)

    return CaptureResult(
        pcap_path=pcap_path,
        interface=interface,
        requested_duration=duration,
        started_at=started.isoformat(),
        ended_at=ended.isoformat(),
        actual_duration=round(elapsed, 3),
        interrupted=interrupted,
        file_size=size,
        capture_filter=capture_filter,
    )


def _stop_process(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            proc.terminate()
        else:
            proc.send_signal(signal.SIGINT)  # lets tshark flush the pcapng cleanly
        proc.wait(timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        proc.kill()
