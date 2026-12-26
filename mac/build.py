"""Builds Privacy Protector for Mac on a macOS runner (.github/workflows/mac.yml): no Mac is needed here.

    python mac/build.py     ->  mac/dist/Privacy Protector.app and mac/dist/PrivacyProtector-Mac.dmg

The app is signed ad hoc only (no Apple Developer Program): the first open needs
System Settings › Privacy & Security › «Open Anyway».
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

MAC = Path(__file__).resolve().parent
REPO = MAC.parent
DIST, WORK = MAC / "dist", MAC / "build"
NAME = "Privacy Protector"
BUNDLE = DIST / f"{NAME}.app"
DMG = DIST / "PrivacyProtector-Mac.dmg"
# Windows-only parts that the Mac build never loads.
EXCLUDE = ("pystray", "win32com", "pythoncom", "pywintypes", "win32event", "win32api", "tkinter", "pytest", "IPython")


def version() -> str:
    return (REPO / "VERSION").read_text(encoding="utf-8").strip()


def build_app() -> None:
    command = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--windowed", "--name", NAME,
        "--icon", str(REPO / "web" / "assets" / "Privacy Protector.png"),
        "--osx-bundle-identifier", "io.github.ibnkabed.privacyprotector", "--paths", str(REPO),
        "--add-data", f"{REPO / 'web'}:web", "--add-data", f"{REPO / 'tools'}:tools",
        "--add-data", f"{REPO / 'VERSION'}:.", "--add-data", f"{REPO / 'LICENSE'}:.", "--add-data", f"{REPO / 'NOTICE'}:.",
        "--hidden-import", "app", "--hidden-import", "privacy_protector", "--collect-submodules", "webview",
        "--distpath", str(DIST), "--workpath", str(WORK), "--specpath", str(WORK),
    ]
    for module in sorted(p.stem for p in REPO.glob("*.py")):
        command += ["--hidden-import", module]
    for module in EXCLUDE:
        command += ["--exclude-module", module]
    subprocess.run([*command, str(MAC / "main.py")], check=True, cwd=MAC)
    info = BUNDLE / "Contents" / "Info.plist"
    for key, value in (("CFBundleShortVersionString", version()),
                       ("LSMinimumSystemVersion", "12.0"), ("NSHumanReadableCopyright", "Copyright (c) 2026 IbnKabed")):
        subprocess.run(["plutil", "-replace", key, "-string", value, str(info)], check=True)
    subprocess.run(["plutil", "-replace", "NSLocalNetworkUsageDescription", "-string",
                    "Your phone asks this Mac for names (DNS) over your Wi-Fi, so Privacy Protector can block trackers.",
                    str(info)], check=True)
    # A new build number each time, written before the signature.
    subprocess.run([sys.executable, str(REPO / "ci" / "version_guard.py"), "number", str(info)], check=True)
    subprocess.run(["codesign", "--force", "--deep", "--sign", "-", str(BUNDLE)], check=True)   # ad hoc


def build_dmg() -> None:
    stage = WORK / "dmg"
    shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)
    subprocess.run(["ditto", str(BUNDLE), str(stage / BUNDLE.name)], check=True)
    (stage / "Applications").symlink_to("/Applications")
    DMG.unlink(missing_ok=True)
    subprocess.run(["hdiutil", "create", "-volname", NAME, "-srcfolder", str(stage), "-ov", "-format", "UDZO", str(DMG)],
                   check=True)


if __name__ == "__main__":
    build_app()
    build_dmg()
    print(DMG, DMG.stat().st_size)
