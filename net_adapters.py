"""Network cards with a default route and their DNS servers, read from Windows directly without PowerShell.

The "does this computer go through the engine?" check used to run PowerShell with `Get-NetRoute` and `Get-NetAdapter`,
which took 16-25 seconds when WMI slowed down (`Get-NetAdapter` alone 12 seconds), so `/api/pc/status` timed out.
`GetAdaptersAddresses` from iphlpapi reads the same from memory in a fraction of a second, without WMI.
"""

from __future__ import annotations

import ctypes
import socket
from ctypes import wintypes

AF_UNSPEC, AF_INET, AF_INET6 = 0, 2, 23
GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_INCLUDE_GATEWAYS = 0x2, 0x4, 0x80
IF_OPER_STATUS_UP = 1
ERROR_BUFFER_OVERFLOW = 111


class _SocketAddress(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class _Address(ctypes.Structure):
    """Common header of the DNS and gateway lists: length, then next, then the address."""


_Address._fields_ = [("Alignment", ctypes.c_ulonglong), ("Next", ctypes.POINTER(_Address)), ("Address", _SocketAddress)]


class _Adapter(ctypes.Structure):
    pass


_Adapter._fields_ = [
    ("Alignment", ctypes.c_ulonglong),
    ("Next", ctypes.POINTER(_Adapter)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.c_void_p),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.POINTER(_Address)),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", wintypes.ULONG),
    ("Flags", wintypes.ULONG),
    ("Mtu", wintypes.ULONG),
    ("IfType", wintypes.ULONG),
    ("OperStatus", ctypes.c_int),
    ("Ipv6IfIndex", wintypes.ULONG),
    ("ZoneIndices", wintypes.ULONG * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_ulonglong),
    ("ReceiveLinkSpeed", ctypes.c_ulonglong),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", ctypes.POINTER(_Address)),
]


def _text(address: _SocketAddress) -> tuple[int, str]:
    if not address.lpSockaddr:
        return 0, ""
    family = ctypes.c_ushort.from_address(address.lpSockaddr).value
    if family == AF_INET:
        raw = ctypes.string_at(address.lpSockaddr + 4, 4)
        return family, socket.inet_ntop(socket.AF_INET, raw)
    if family == AF_INET6:
        raw = ctypes.string_at(address.lpSockaddr + 8, 16)
        return family, socket.inet_ntop(socket.AF_INET6, raw)
    return family, ""


def _walk(first) -> list[tuple[int, str]]:
    out, node = [], first
    while node:
        out.append(_text(node.contents.Address))
        node = node.contents.Next
    return out


def default_route_adapters() -> list[dict]:
    """Every working card with an IPv4 gateway (a 0.0.0.0/0 route), with its name and DNS servers in order. Unreadable: an empty list."""
    iphlpapi = ctypes.windll.iphlpapi
    flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS
    size = wintypes.ULONG(32 * 1024)
    for _ in range(4):
        buffer = ctypes.create_string_buffer(size.value)
        result = iphlpapi.GetAdaptersAddresses(AF_UNSPEC, flags, None, buffer, ctypes.byref(size))
        if result != ERROR_BUFFER_OVERFLOW:
            break
    else:
        return []
    if result != 0:
        return []
    rows = []
    node = ctypes.cast(buffer, ctypes.POINTER(_Adapter))
    while node:
        adapter = node.contents
        gateways = _walk(adapter.FirstGatewayAddress)
        if adapter.OperStatus == IF_OPER_STATUS_UP and any(family == AF_INET for family, _ in gateways):
            servers = _walk(adapter.FirstDnsServerAddress)
            rows.append({
                "name": adapter.FriendlyName or "",
                "v4": [text for family, text in servers if family == AF_INET],
                "v6": [text.split("%")[0] for family, text in servers if family == AF_INET6],
            })
        node = adapter.Next
    return rows
