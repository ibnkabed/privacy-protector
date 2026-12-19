"""The engine does not live as a child of an agent session.

When a terminal or another tool starts the engine, it becomes a descendant of the agent program.
If that program is closed, all its descendants are closed with it, so blocking and mobile DNS drop
without any error in the engine. This happened more than once.

So on startup the engine checks its chain of parents. If it finds an agent program in that chain, it
relaunches itself with the same arguments via WMI (``Win32_Process.Create``), so it becomes a child of
``WmiPrvSE.exe`` in the user's own session, and then exits before opening any port. ``--attached``
keeps it tied to whoever deliberately wants to run it in the foreground.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path


# Agent programs whose descendants are closed when they are closed.
AGENT_PROGRAMS = {"claude.exe", "codex.exe"}
TH32CS_SNAPPROCESS = 0x2


class _Entry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD), ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260),
    ]


_LAST: tuple[float, dict[int, tuple[int, str]]] = (0.0, {})
REUSE_S = 0.5


def _processes(need: int | None = None) -> dict[int, tuple[int, str]]:
    """Each process ID ← (its parent's ID, its name), from a single snapshot without a subprocess.

    A snapshot taken less than half a second ago is reused while it holds the wanted process `need`:
    a burst of new processes no longer takes one full snapshot each (about 10 ms apiece)."""
    import time as _time
    global _LAST
    stamp, table = _LAST
    if table and _time.monotonic() - stamp < REUSE_S and (need is None or need in table):
        return table
    table = _snapshot()
    _LAST = (_time.monotonic(), table)
    return table


def _snapshot() -> dict[int, tuple[int, str]]:
    kernel = ctypes.windll.kernel32
    snapshot = kernel.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    table: dict[int, tuple[int, str]] = {}
    entry = _Entry()
    entry.dwSize = ctypes.sizeof(_Entry)
    try:
        ok = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            table[entry.th32ProcessID] = (entry.th32ParentProcessID, entry.szExeFile)
            ok = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return table


def _started(pid: int) -> int:
    """The process start time (FILETIME), or 0 when it cannot be read (protected system processes)."""
    kernel = ctypes.windll.kernel32
    kernel.OpenProcess.restype = ctypes.c_void_p
    handle = kernel.OpenProcess(0x1000, False, int(pid))   # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return 0
    try:
        created, exited, kernel_t, user_t = (ctypes.c_ulonglong() for _ in range(4))
        ok = kernel.GetProcessTimes(ctypes.c_void_p(handle), ctypes.byref(created), ctypes.byref(exited),
                                    ctypes.byref(kernel_t), ctypes.byref(user_t))
        return int(created.value) if ok else 0
    finally:
        kernel.CloseHandle(ctypes.c_void_p(handle))


def _parent_older(parent: int, child: int) -> bool:
    """A parent is really the parent only if it started before its child: Windows reuses a dead parent's ID for a
    new process, so a stale ID could make a WMI start look like a start from an agent and loop a relaunch.
    A start time that cannot be read also stops the climb."""
    up, me = _started(parent), _started(child)
    return bool(up and me and up <= me)


def agent_ancestor(pid: int | None = None) -> str:
    """Name of the first agent program in the process's parent chain, or an empty string."""
    if os.name != "nt":
        return ""
    table = _processes()
    current, seen = pid or os.getpid(), set()
    while current in table and current not in seen:
        seen.add(current)
        parent, _ = table[current]
        if parent not in table or not _parent_older(parent, current):
            return ""
        name = table[parent][1]
        if name.lower() in AGENT_PROGRAMS:
            return name
        current = parent
    return ""


def relaunch_detached(argv: list[str]) -> bool:
    """Starts a copy of the engine with the same arguments via WMI, so it does not inherit the agent's tree. Returns whether it succeeded."""
    python = Path(sys.executable)
    pythonw = python.with_name("pythonw.exe")
    exe = pythonw if pythonw.exists() else python
    command_line = subprocess.list2cmdline([str(exe), str(Path(argv[0]).resolve()), *argv[1:]])
    # Win32_Process.Create through pywin32 directly, without PowerShell.
    try:
        import win_native

        code, _pid = win_native.wmi_create_process(command_line, str(Path(argv[0]).resolve().parent))
    except Exception:  # noqa: BLE001 - WMI unavailable
        return False
    return code == 0
