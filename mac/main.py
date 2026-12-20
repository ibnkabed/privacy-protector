"""Privacy Protector for Mac: the same engine as the Windows version, protecting your phone from a Mac.

The engine (app.py: the DNS engine, the review, the dashboard on 127.0.0.1:8733) runs in this process, and its
dashboard shows in a normal Mac window. Closing the window only minimizes it to the Dock, so protection keeps
running; Quit (Cmd+Q) stops the app. It starts at login through a LaunchAgent, minimized. A second start only shows
the window of the copy that is already running. `--selftest` checks the build.

On a Mac it protects the phone only (the Mac is the phone's DNS server). PC protection, device access, Outlook mail,
Windows Defender and the temp cleanup read or change Windows itself and are left out (see README).
"""
from __future__ import annotations

import fcntl
import json
import logging
import os
import plistlib
import sys
import threading
import time
import urllib.request
from logging.handlers import RotatingFileHandler
from pathlib import Path

if not getattr(sys, "frozen", False):          # from the source tree: the engine beside this folder
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import paths  # noqa: E402

APP_NAME = "Privacy Protector"
WEB_PORT = 8733
DASHBOARD = f"http://127.0.0.1:{WEB_PORT}/"
SUPPORT = paths.DATA_ROOT.parent                  # ~/Library/Application Support/Privacy Protector
LOCK = SUPPORT / "running.lock"
AGENT_ID = "io.github.ibnkabed.privacyprotector"
AGENT = Path.home() / "Library" / "LaunchAgents" / f"{AGENT_ID}.plist"
WIDTH, HEIGHT = 1180, 780

log = logging.getLogger("pp.mac")


def _setup_logging() -> None:
    (SUPPORT / "logs").mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(SUPPORT / "logs" / "privacy-protector.log", maxBytes=2_000_000, backupCount=1,
                                  encoding="utf-8")
    logging.basicConfig(level=logging.INFO, handlers=[handler], format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def engine_running(timeout: float = 1.5) -> bool:
    try:
        with urllib.request.urlopen(DASHBOARD + "api/health", timeout=timeout) as reply:
            return bool(json.loads(reply.read().decode("utf-8")).get("ok"))
    except (OSError, ValueError):
        return False


def _start_at_login() -> None:
    """A LaunchAgent that opens the app at login, minimized, so the phone stays protected."""
    if not getattr(sys, "frozen", False):
        return
    agent = {"Label": AGENT_ID, "ProgramArguments": [sys.executable, "--background"], "RunAtLoad": True,
             "ProcessType": "Interactive"}
    try:
        data = plistlib.dumps(agent)
        if not AGENT.exists() or AGENT.read_bytes() != data:
            AGENT.parent.mkdir(parents=True, exist_ok=True)
            AGENT.write_bytes(data)
    except OSError as error:
        log.warning("could not write the login item: %s", error)


def _run_engine() -> None:
    import app

    sys.argv = [sys.argv[0], "--no-tray", "--attached"]
    try:
        app.main()
    except Exception:  # noqa: BLE001
        log.exception("the engine stopped")


class MacWindow:
    def __init__(self, url: str, start_hidden: bool):
        self.url, self.start_hidden, self.window, self.quitting = url, start_hidden, None, False

    def _closing(self):
        if self.quitting:
            return True
        threading.Thread(target=self.window.minimize, daemon=True).start()
        return False                                   # keep protecting: minimize instead

    def run(self) -> None:
        import webview

        self.window = webview.create_window(APP_NAME, self.url, width=WIDTH, height=HEIGHT, min_size=(900, 600),
                                            minimized=self.start_hidden, background_color="#05070D")
        self.window.events.closing += self._closing
        webview.start(private_mode=False, storage_path=str(SUPPORT / "webview"))


def selftest() -> int:
    """Imports the whole engine and checks what the Mac build relies on, without opening any port."""
    result = {"ok": True, "version": (paths.APP_ROOT / "VERSION").read_text(encoding="utf-8").strip()
              if (paths.APP_ROOT / "VERSION").exists() else "", "platform": sys.platform}
    try:
        import webview  # noqa: F401

        import app
        import settings

        assert (app.WEB_ROOT / "orbit.html").exists(), "the dashboard is missing"
        assert str(paths.DATA_ROOT).startswith(str(Path.home() / "Library")), paths.DATA_ROOT
        data = settings.normalize({"phone": True, "pc": True, "outlook": True, "capabilities": True})
        assert data["phone"] and not data["pc"] and not data["outlook"] and not data["capabilities"]["enabled"], data
        result["address"] = app.current_dns_address()
    except Exception as error:  # noqa: BLE001
        result = {"ok": False, "error": f"{error.__class__.__name__}: {error}"}
    SUPPORT.mkdir(parents=True, exist_ok=True)
    (SUPPORT / "selftest.json").write_text(json.dumps(result), encoding="utf-8")
    print(json.dumps(result))
    return 0 if result["ok"] else 1


def run_helper(argv: list[str]) -> int:
    """The engine runs its helpers as ``<interpreter> <script.py> ...``; inside the app the interpreter is this
    program, so the script runs here."""
    import privacy_protector

    return privacy_protector.run_helper(argv)


def main(argv: list[str]) -> int:
    if len(argv) > 1 and argv[1].endswith(".py"):
        return run_helper(argv[1:])
    if "--selftest" in argv:
        return selftest()
    SUPPORT.mkdir(parents=True, exist_ok=True)
    lock = open(LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.system(f"open -a '{APP_NAME}'")             # noqa: S605 - brings the running copy forward
        return 0
    _setup_logging()
    _start_at_login()
    threading.Thread(target=_run_engine, name="engine", daemon=True).start()
    for _ in range(300):
        if engine_running(0.5):
            break
        time.sleep(0.1)
    try:
        MacWindow(DASHBOARD, start_hidden="--background" in argv).run()      # blocks until Quit
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
