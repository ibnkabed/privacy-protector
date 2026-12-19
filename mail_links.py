"""A click on a link in your mail is your decision, so blocking does not stop it.

Choosing to click a link is a decision made on where it goes and what it does, so nothing should stop it afterwards,
unless it is a clear security problem or privacy violation. Senders' links often pass through a click-tracking host,
which the app blocks, so the click never reached its destination.

So when each non-dangerous message is checked, every link that passes through a blocked host is rewritten:
- unwrapped to its real destination without the network when the link itself carries it (Customer.io and ?url=… links),
  so the tracker never learns of the click at all;
- otherwise written as a signed local pass /go that opens the blocked host for a short while on the click alone, then
  redirects the browser to it.
The link stays as it is, blocked, if its destination is on a phishing list (a security problem) or its host is one you
always block.
The block itself is never lifted: the pass is for that host alone, and every click is logged as a line (when, why,
which host) in click-passes.ndjson.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html as html_lib
import json
import re
import secrets
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, quote, unquote, urlsplit

PASS_SECONDS = 120  # the host's pass after a click: enough for the redirect and the redirects that follow it
GO_PREFIX = "http://127.0.0.1:8733/go?"
REASON = "a click on a link in an e-mail"
# Buttons Outlook draws with VML (<v:roundrect href>) are clickable links too
HREF = re.compile(r"""(<(?:a|v:[a-z]+)\b[^>]*?\bhref\s*=\s*)(["'])(.*?)\2""", re.I | re.S)
TARGET_KEYS = ("url", "u", "redirect", "redirect_url", "redirect_uri", "target", "dest", "destination", "link",
               "href", "r", "to", "goto")
CUSTOMERIO = re.compile(r"^/e/c/([A-Za-z0-9_\-]+)")


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _web(url: str) -> bool:
    return url.lower().startswith(("http://", "https://")) and bool(host_of(url))


def _b64(text: str) -> str:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return ""


def _carried(url: str) -> str:
    """The destination a tracking link carries inside itself, or an empty string."""
    parts = urlsplit(url)
    found = CUSTOMERIO.match(parts.path)
    if found:
        try:
            target = str(json.loads(_b64(found.group(1)) or "{}").get("href") or "")
        except (ValueError, AttributeError):
            target = ""
        if _web(target):
            return target
    for key, value in parse_qsl(parts.query, keep_blank_values=False):
        if key.lower() not in TARGET_KEYS:
            continue
        for candidate in (value, unquote(value), _b64(value)):
            if _web(candidate):
                return candidate
    return ""


def unwrap(url: str, depth: int = 4) -> str:
    """Unwraps a chain of tracking links to its destination without the network. What cannot be unwrapped comes back as it is."""
    for _ in range(depth):
        target = _carried(url)
        if not target or target == url:
            break
        url = target
    return url


class LinkGate:
    """Rewrites a message's links and opens the pass on a click. blocked, threat and locked are given by the engine."""

    def __init__(self, directory: Path, blocked: Callable[[str], bool], threat: Callable[[str], bool],
                 locked: Callable[[str], bool], base: str = GO_PREFIX):
        self.blocked, self.threat, self.locked, self.base = blocked, threat, locked, base
        self.log_path = Path(directory) / "click-passes.ndjson"
        key_path = Path(directory) / "link-signing.key"  # outside Git (*.key)
        try:
            self.key = key_path.read_bytes()
        except OSError:
            self.key = secrets.token_bytes(32)
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key_path.write_bytes(self.key)
        self.passes: dict[str, float] = {}
        self.lock = threading.Lock()

    def _sign(self, url: str) -> str:
        return hmac.new(self.key, url.encode("utf-8"), hashlib.sha256).hexdigest()[:32]

    def go_url(self, url: str) -> str:
        return f"{self.base}u={quote(url, safe='')}&s={self._sign(url)}"

    def refused(self, url: str) -> bool:
        """A security problem or a clear violation: the link stays as it is and gets no pass."""
        host = host_of(url)
        return not host or self.threat(url) or self.locked(host)

    def target_for(self, href: str) -> str | None:
        """The new link for a link in a message, or None to leave it as it is."""
        url = html_lib.unescape(href).strip()
        if not _web(url) or not self.blocked(host_of(url)):
            return None
        target = unwrap(url)
        if self.refused(url) or self.refused(target):
            return None
        if target != url and not self.blocked(host_of(target)):
            return target
        return self.go_url(target)

    def rewrite(self, html: str) -> tuple[str, int]:
        count = 0

        def swap(match: Any) -> str:
            nonlocal count
            new = self.target_for(match.group(3))
            if new is None:
                return match.group(0)
            count += 1
            return f"{match.group(1)}{match.group(2)}{html_lib.escape(new, quote=True)}{match.group(2)}"

        return HREF.sub(swap, html or ""), count

    def embed(self, item: Any) -> int:
        """Writes the message's new links into it and saves it, read state unchanged. Returns how many links changed."""
        html, count = self.rewrite(str(item.HTMLBody or ""))
        if count:
            unread = bool(item.UnRead)
            item.HTMLBody = html
            item.UnRead = unread
            item.Save()
        return count

    def open(self, url: str, signature: str) -> str | None:
        """A click on a pass: its host opens for PASS_SECONDS and the link is returned to redirect to, or None if it is not a pass the app wrote."""
        if not hmac.compare_digest(self._sign(url), str(signature or "")) or not _web(url) or self.refused(url):
            return None
        host = host_of(url)
        with self.lock:
            self.passes[host] = time.monotonic() + PASS_SECONDS
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"at": datetime.now().astimezone().isoformat(timespec="seconds"), "host": host,
                                         "who": "user-click", "why": REASON, "seconds": PASS_SECONDS},
                                        ensure_ascii=False) + "\n")
        return url

    def passing(self, domain: str) -> bool:
        """Does the host (or one of its parents) have an open click pass? The DNS engine asks before blocking."""
        if not self.passes:
            return False
        domain, now = domain.lower().rstrip("."), time.monotonic()
        with self.lock:
            for host, until in list(self.passes.items()):
                if until < now:
                    self.passes.pop(host, None)
                elif domain == host or domain.endswith("." + host):
                    return True
        return False
