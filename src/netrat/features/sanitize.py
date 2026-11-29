"""Handling of untrusted, network-derived strings and LLM privacy.

DNS names, TLS SNI and HTTP Host values are chosen by whoever generates the traffic,
so they could contain text crafted to manipulate an LLM ("ignore previous
instructions ..."). Defences applied before anything reaches the model:

1. Values that are not plain hostnames (letters, digits, '.', '-', '_', '*') have every
   other character escaped as \\xNN, so sentences become inert tokens like
   "ignore\\x20previous\\x20instructions" while remaining visible as evidence.
2. Length is capped.
3. The prompt wraps all data in a JSON block explicitly labelled as untrusted data.

Optionally, private/LAN IP addresses are replaced by stable aliases (LAN-HOST-1, ...)
so internal addressing is not sent to a third-party API.
"""

from __future__ import annotations

import ipaddress
import re

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9*_.-]+$")
_SAFE_CHAR_RE = re.compile(r"[A-Za-z0-9*_.-]")
MAX_NAME_LEN = 120


def is_plain_hostname(value: str) -> bool:
    return bool(_HOSTNAME_RE.match(value or "")) and len(value) <= 253


def sanitize_name(value, max_len: int = MAX_NAME_LEN) -> str:
    s = str(value)
    if not is_plain_hostname(s):
        s = "".join(
            c if _SAFE_CHAR_RE.match(c) else (f"\\x{ord(c):02x}" if ord(c) < 256 else f"\\u{ord(c):04x}")
            for c in s
        )
    if len(s) > max_len:
        s = s[:max_len] + "...[truncated]"
    return s


def ip_scope(value: str) -> str:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return "invalid"
    if addr.is_multicast:
        return "multicast"
    if isinstance(addr, ipaddress.IPv4Address) and value == "255.255.255.255":
        return "broadcast"
    if addr.is_loopback:
        return "loopback"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_link_local:
        return "link_local"
    if addr.is_private:
        return "private"
    if addr.is_global:
        return "public"
    return "reserved"


def is_local_scope(scope: str) -> bool:
    return scope in {"private", "link_local", "loopback"}


class IPAliaser:
    """Replace private / link-local addresses with stable aliases (when enabled)."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self.mapping: dict[str, str] = {}

    def __call__(self, value):
        if value is None or not self.enabled:
            return value
        value = str(value)
        if not is_local_scope(ip_scope(value)):
            return value
        if value not in self.mapping:
            prefix = "LAN6-HOST" if ":" in value else "LAN-HOST"
            self.mapping[value] = f"{prefix}-{len(self.mapping) + 1}"
        return self.mapping[value]
