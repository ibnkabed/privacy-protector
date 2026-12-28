"""Keeps every build and every Release of this repository under its own version.

    python ci/version_guard.py number <Info.plist> [...]     writes a new CFBundleVersion and hands it on as APP_BUILD
    python ci/version_guard.py verify <Info.plist> <part>    the finished app carries APP_BUILD and the part's version
    python ci/version_guard.py build <part>                  stops a build whose code changed since the last Release
                                                             while its version did not (skipped on a CI machine)
    python ci/version_guard.py release <tag>                 stops a Release whose tag and versions do not match

The build number is the base in the Info.plist plus the minutes since 2026-01-01 UTC. A workflow's own run number is
not used: each build service, and each workflow file, counts from 1 on its own, so a build made on another service
could get a number that was already used. The base is never lowered.
The parts of the repository, and where each writes its version, are in version_parts.json beside this file.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
EPOCH = 1767225600          # 2026-01-01 00:00 UTC
# The block every Android build file here numbers itself with; a change in how a build is numbered is no change of the app.
NUMBERING = "9948120a0d0b9cfe17cd8f2776d65df55b0ca225a80c6191fcd475ecf1205163"
SKIP = [":(exclude,glob)**/tests/**", ":(exclude,glob)**/androidTest/**", ":(exclude,glob)**/*.md"]


class Stop(Exception):
    pass


def key(text: str) -> tuple[int, ...]:
    """1.2, 1.2.0 and (1, 2, 0, 0) are the same version."""
    numbers = [int(n) for n in re.findall(r"\d+", text)]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def git(root: Path, *args: str) -> str | None:
    try:
        done = subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=root, capture_output=True)
    except FileNotFoundError:
        return None
    return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None


def parts_of(root: Path) -> dict:
    return json.loads((root / "ci" / "version_parts.json").read_text(encoding="utf-8"))


def version_of(root: Path, name: str, part: dict, ref: str | None = None) -> str | None:
    """The part's version in the working files, or at a tag; None when the part did not exist there."""
    found = []
    for file, pattern in part["version"]:
        path = root / file
        if ref:
            text = git(root, "show", f"{ref}:{file}")
        else:
            text = path.read_text(encoding="utf-8-sig") if path.is_file() else None
        match = re.search(pattern, text) if text else None
        if not match:
            if ref:
                continue
            raise Stop(f"{name}: no version in {file}")
        found.append((file, match[1]))
    if not ref and len({key(v) for _, v in found}) > 1:
        raise Stop(f"{name}: its files carry different versions: " + ", ".join(f"{f} = {v}" for f, v in found))
    return found[0][1] if found else None


def tags_of(root: Path) -> list[str]:
    tags = (git(root, "tag", "-l", "v[0-9]*") or "").split()
    return sorted(tags, key=key)


def without_numbering(text: str) -> str:
    """An Android build file without the automatic numbering: its block, only when it is word for word the known one,
    and the versionCode line."""
    text = text.replace("\r\n", "\n")
    block = re.search(r"// versionCode grows by itself.*?\n(?=android \{)", text, re.S)
    if block and hashlib.sha256(block[0].encode()).hexdigest() == NUMBERING:
        text = text.replace(block[0], "")
    return re.sub(r"(?m)^\s*versionCode = \d+(?:\s*\+ commitCount)?[ \t]*(?://.*)?\n", "", text)


def only_numbering(root: Path, file: str, since: str) -> bool:
    """Whether the build number is all that changed in this file: the app itself is the same."""
    if not file.endswith("build.gradle.kts") or not (root / file).is_file():
        return False
    before = git(root, "show", f"{since}:{file}")
    return before is not None and without_numbering(before) == without_numbering((root / file).read_text(encoding="utf-8"))


def changed(root: Path, part: dict, since: str) -> bool:
    paths = [*part["paths"], *SKIP]
    tracked = git(root, "diff", "--relative", "--name-only", since, "--", *paths)
    if tracked is None:
        raise Stop(f"cannot compare with {since}")
    moved = [f for f in tracked.splitlines() if f.strip() and not only_numbering(root, f, since)]
    return bool(moved or (git(root, "ls-files", "-o", "--exclude-standard", "--", *paths) or "").strip())


def check(root: Path, only: str | None = None, tag: str | None = None) -> list[str]:
    parts = parts_of(root)
    if only and only not in parts:
        raise Stop(f"no part named {only}; parts: {', '.join(parts)}")
    earlier = [t for t in tags_of(root) if t != tag]
    last = earlier[-1] if earlier else None
    problems, versions = [], {}
    if tag and last and key(tag) <= key(last):
        problems.append(f"the tag {tag} is not higher than the last one, {last}")
    for name, part in parts.items():
        if only and name != only:
            continue
        now = versions[name] = version_of(root, name, part)
        before = version_of(root, name, part, last) if last else None
        moved = before is None or changed(root, part, last)
        if before and key(now) < key(before):
            problems.append(f"{name}: {now} is lower than {before} in {last}")
        elif before and moved and key(now) == key(before):
            problems.append(f"{name}: changed since {last} but still {now}; raise its version")
        if tag and moved and key(now) != key(tag):
            problems.append(f"{name}: its version is {now}, the tag is {tag}")
    if tag and not any(key(v) == key(tag) for v in versions.values()):
        problems.append(f"no part carries the version of {tag}: " + ", ".join(f"{n} {v}" for n, v in versions.items()))
    return problems


def number(paths: list[str]) -> int:
    build = 0
    for path in paths:
        with open(path, "rb") as f:
            info = plistlib.load(f)
        base = str(info.get("CFBundleVersion", "0"))
        build = build or (int(base) if base.isdigit() else 0) + int(time.time() - EPOCH) // 60
        info["CFBundleVersion"] = str(build)
        with open(path, "wb") as f:
            plistlib.dump(info, f, sort_keys=False)
        line = f"{info.get('CFBundleShortVersionString', '')} ({build})"
        print(f"{path}: {line}")
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
                f.write(line + "\n")
    if os.environ.get("GITHUB_ENV"):
        with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as f:
            f.write(f"APP_BUILD={build}\n")
    return build


def verify(root: Path, path: str, name: str) -> None:
    with open(path, "rb") as f:
        info = plistlib.load(f)
    want, got = os.environ.get("APP_BUILD"), str(info.get("CFBundleVersion"))
    if not want:
        raise Stop("APP_BUILD is not set: run `number` before the build")
    if got != want:
        raise Stop(f"the finished app carries build {got}, not {want}")
    short, version = str(info.get("CFBundleShortVersionString")), version_of(root, name, parts_of(root)[name])
    if key(short) != key(version):
        raise Stop(f"the finished app carries version {short}, not {version}")
    print(f"{name} {short} ({got})")


def main(args: list[str]) -> int:
    root = HERE.parent
    try:
        if len(args) >= 2 and args[0] == "number":
            number(args[1:])
        elif len(args) == 3 and args[0] == "verify":
            verify(root, args[1], args[2])
        elif len(args) == 2 and args[0] in ("build", "release"):
            if args[0] == "build" and (os.environ.get("CI") or git(root, "rev-parse", "HEAD") is None):
                return 0            # a test build on a CI machine, or a source folder without its history
            if args[0] == "release" and git(root, "rev-parse", "HEAD") is None:
                raise Stop("the Git history is needed to check a Release")
            if args[0] == "release" and (git(root, "rev-parse", "--is-shallow-repository") or "").strip() == "true":
                raise Stop("the full Git history is needed to check a Release (fetch-depth: 0)")
            problems = check(root, only=args[1]) if args[0] == "build" else check(root, tag=args[1])
            if problems:
                raise Stop("\n  ".join(problems))
            print("versions: OK")
        else:
            print(__doc__)
            return 2
    except Stop as e:
        print(f"version guard, stopped:\n  {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
