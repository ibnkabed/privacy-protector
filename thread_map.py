"""The app's thread map: each thread's name and its Windows thread ID.

Windows measures processor time per thread by ID only, and Python names its threads by name only; without this map
nobody can tell which loop takes the processor. Written to `<data dir>/pc/threads.json` a minute after start and every
10 minutes: {Windows ID: thread name}, with no measuring inside the app and no noticeable cost.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

EVERY_S = 600.0


def snapshot() -> dict[str, str]:
    return {str(t.native_id): t.name for t in threading.enumerate() if t.native_id is not None}


def write(path: Path) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(snapshot(), ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def start(path: Path, stop: threading.Event | None = None) -> None:
    stop = stop or threading.Event()

    def loop() -> None:
        if stop.wait(60.0):
            return
        while True:
            write(path)
            if stop.wait(EVERY_S):
                return

    threading.Thread(target=loop, name="thread-map", daemon=True).start()
