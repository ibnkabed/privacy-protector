"""Mail images always show in Outlook.

Classic Outlook draws a message with the Word engine, so it cannot show WebP, AVIF and similar formats, and some senders
send their images in them whatever the link's extension says, so the message shows without images. So when each
non-dangerous message is checked, each content image in it is fetched once, as Outlook fetches it (Accept: */*), and one
in a format Outlook cannot draw is converted to PNG and embedded in the message itself as a hidden attachment (cid).

Blocking stays as it is: no tracking pixel (1×1 or hidden) is fetched, nor a host named for tracking or clicks, nor a host
the app blocks, nor a redirect through a blocked host. Nothing of the message is kept, logged or sent to a model.
"""

from __future__ import annotations

import html as html_lib
import io
import logging
import re
import tempfile
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import mail_images

# What classic Outlook draws by itself: its link is left as it is.
RENDERABLE = {"image/png", "image/jpeg", "image/jpg", "image/pjpeg", "image/gif", "image/bmp", "image/x-ms-bmp"}
MAX_IMAGES = 60
MAX_BYTES = 8 * 1024 * 1024
TIMEOUT = 8
HEADERS = {"Accept": "*/*", "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Microsoft Outlook 16.0"}
CONTENT_ID = "http://schemas.microsoft.com/mapi/proptag/0x3712001F"
HIDDEN = "http://schemas.microsoft.com/mapi/proptag/0x7FFE000B"
BY_VALUE = 1


def image_urls(html: str) -> list[str]:
    """Content image links in the message as written, without tracking pixels or tracking hosts."""
    urls: list[str] = []
    for tag in mail_images.IMG_TAG.findall(html or ""):
        match = mail_images.SRC.search(tag)
        if not match or mail_images.PIXEL.search(tag):
            continue
        host = match.group(2).lower().rstrip(".")
        if mail_images.TRACKER_LABEL.match(host) or match.group(1) in urls:
            continue
        urls.append(match.group(1))
    return urls[:MAX_IMAGES]


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: ANN002, ANN003 - redirects are followed by hand
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _open(url: str) -> tuple[int, dict[str, str], Any]:
    """One request without following redirects: (status, headers, readable body)."""
    request = urllib.request.Request(url, headers=HEADERS)
    try:
        response = _OPENER.open(request, timeout=TIMEOUT)
    except urllib.error.HTTPError as error:   # a 3xx comes back here when redirects are not followed
        return error.code, dict(error.headers or {}), error
    return response.status, dict(response.headers), response


def fetch(url: str, blocked: Callable[[str], bool]) -> tuple[str, bytes] | None:
    """Fetches the image as Outlook does, following redirects by hand so none passes a blocked host. Returns (type, data)."""
    for _ in range(5):
        host = _host(url)
        if not host or blocked(host) or urlsplit(url).scheme not in ("http", "https"):
            return None
        status, headers, body = _open(url)
        try:
            if status in (301, 302, 303, 307, 308):
                url = urljoin(url, headers.get("Location", ""))
                continue
            if status != 200:
                return None
            kind = headers.get("Content-Type", "").split(";")[0].strip().lower()
            data = body.read(MAX_BYTES + 1)
            return (kind, data) if len(data) <= MAX_BYTES else None
        finally:
            body.close()
    return None


def to_png(data: bytes) -> bytes | None:
    from PIL import Image

    try:
        with Image.open(io.BytesIO(data)) as image:
            frame = image.convert("RGBA")
            out = io.BytesIO()
            frame.save(out, "PNG", optimize=True)
            return out.getvalue()
    except Exception:  # noqa: BLE001 - a format Pillow cannot open (SVG, for example) stays as it is
        return None


def unrenderable(urls: list[str], blocked: Callable[[str], bool]) -> dict[str, bytes]:
    """Link → PNG, for every image that came in a format Outlook cannot draw."""
    found: dict[str, bytes] = {}
    for url in urls:
        try:
            got = fetch(html_lib.unescape(url), blocked)
        except Exception as error:  # noqa: BLE001 - an image that could not be fetched stays as it is
            logging.debug("mail inline fetch: %s", type(error).__name__)
            continue
        if not got or got[0] in RENDERABLE or (got[0] and not got[0].startswith("image/") and got[0] != "application/octet-stream"):
            continue
        png = to_png(got[1])
        if png:
            found[url] = png
    return found


STYLE = re.compile(r"""\bstyle\s*=\s*(["'])(.*?)\1""", re.I | re.S)
SIZE_ATTR = re.compile(r"""\s(width|height)\s*=\s*(["']?)([^"'\s>]*)\2""", re.I)
PX = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(px)?\s*$", re.I)


def _px(value: str) -> float | None:
    match = PX.match(value or "")
    return float(match.group(1)) if match else None


def box(tag: str, natural: tuple[int, int]) -> tuple[int, int] | None:
    """The size in pixels the sender wanted. Outlook's Word engine ignores width:auto and CSS maximums and draws the
    image at its natural size, so the size is computed from the written length and the image's ratio (otherwise some
    senders' images showed larger than intended)."""
    css: dict[str, float] = {}
    style = STYLE.search(tag)
    for part in (style.group(2) if style else "").split(";"):
        name, _, value = part.partition(":")
        number = _px(value.replace("!important", ""))
        if number:
            css[name.strip().lower()] = number  # the last one wins, as in CSS, and auto does not erase an explicit length before it
    attrs = {m.group(1).lower(): _px(m.group(3)) for m in SIZE_ATTR.finditer(tag)}
    width = css.get("width") or attrs.get("width")
    height = css.get("height") or attrs.get("height")
    nat_w, nat_h = natural
    if not nat_w or not nat_h:
        return None
    if width and not height:
        height = width * nat_h / nat_w
    elif height and not width:
        width = height * nat_w / nat_h
    elif not width and not height:
        width, height = float(nat_w), float(nat_h)
    for limit, side, other in (("max-width", 0, 1), ("max-height", 1, 0)):
        size = [width, height]
        if css.get(limit) and size[side] > css[limit]:
            scale = css[limit] / size[side]
            size = [size[0] * scale, size[1] * scale]
            width, height = size
    return max(1, round(width)), max(1, round(height))


def sized(tag: str, size: tuple[int, int] | None) -> str:
    if not size:
        return tag
    tag = SIZE_ATTR.sub("", tag)
    return re.sub(r"^<img\b", f'<img width="{size[0]}" height="{size[1]}"', tag, flags=re.I)


def rewrite(html: str, cids: dict[str, tuple[str, tuple[int, int]]]) -> str:
    """Swaps each image link for its embedded attachment reference and fixes its size, inside image tags only, so no clickable link is touched."""
    def swap(match: Any) -> str:
        tag = match.group(0)
        for url, (cid, natural) in cids.items():
            if url in tag:
                tag = sized(tag.replace(url, f"cid:{cid}"), box(tag, natural))
        return tag

    return mail_images.IMG_TAG.sub(swap, html)


def embed(item: Any, blocked: Callable[[str], bool]) -> int:
    """Embeds in the message the images Outlook cannot draw. Returns how many."""
    html = str(item.HTMLBody or "")
    images = unrenderable(image_urls(html), blocked)
    if not images:
        return 0
    unread = bool(item.UnRead)
    cids: dict[str, tuple[str, tuple[int, int]]] = {}
    with tempfile.TemporaryDirectory(prefix="pp-mail-") as folder:
        for index, (url, png) in enumerate(images.items(), 1):
            natural = (int.from_bytes(png[16:20], "big"), int.from_bytes(png[20:24], "big"))  # PNG header
            cid = f"pp{index}.{uuid.uuid4().hex[:12]}"
            path = Path(folder) / f"image{index}.png"
            path.write_bytes(png)
            attachment = item.Attachments.Add(str(path), BY_VALUE, 0, path.name)
            accessor = attachment.PropertyAccessor
            accessor.SetProperty(CONTENT_ID, cid)
            accessor.SetProperty(HIDDEN, True)
            cids[url] = (cid, natural)
        item.HTMLBody = rewrite(html, cids)
        item.UnRead = unread
        item.Save()
    return len(cids)
