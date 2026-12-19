"""Fraud and virus detector for mail.

It works entirely on this computer: it visits no link, asks the network about no domain and sends no message text to a model:
  1) public phishing and malware lists, downloaded whole every 6 hours (no question about any one domain, so nobody learns
     what is in your mail), against which every link in the message and its sender domain are matched.
  2) signs of fraud in the message itself: link text showing one site while it leads to another, an "@" trick or an IP link,
     a domain that imitates a known brand (paypa1), a sender named after a known brand but outside its domains, failed sender
     authentication (DMARC, SPF and DKIM in the header), a different reply-to address, and a web-page attachment.
  3) attachments: saved temporarily, scanned by Windows Defender, then deleted; archives are looked into.

The verdict: conclusive proof (a list, a virus, an attachment that runs, a known brand impersonated with failed authentication)
makes it danger, removed as before; two or more weak signs make it suspect, moved to Junk (restorable); one sign is only a reason.
Only the sign's name and the matching domain are kept, never the message text or its links.
"""

from __future__ import annotations

import html as html_lib
import json
import logging
import re
import shutil
import threading
import time
import urllib.request
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import paths
from local_decider import SHARED_PLATFORMS, base_of, shared_platform

LISTS_DIR = paths.DATA_ROOT / "threat-lists"
META_PATH = LISTS_DIR / "meta.json"
SCAN_DIR = paths.PC_ROOT / "mail-scan"
TIMEOUT = 60.0
MAX_BYTES = 20 * 1024 * 1024
REFRESH_EVERY = 6 * 3600
MAX_CHANGE = 0.5
MAX_ATTACHMENT = 100 * 1024 * 1024
SUSPECT_SCORE = 2

# (link, kind, minimum entries, refuse a big change). The OpenPhish list size varies naturally: it is a moving window.
# Measured on real mail, phishing-army alone flagged a Google notification host, so it is never conclusive on its own.
SOURCES = {
    "phishing-filter": ("https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt", "domains", 2000, True),
    "urlhaus-filter": ("https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt", "domains", 2000, True),
    "phishing-army": ("https://phishing.army/download/phishing_army_blocklist.txt", "domains", 20000, True),
    "openphish": ("https://openphish.com/feed.txt", "urls", 50, False),
}
# Curated lists that exclude common sites: a hit on one alone is conclusive. Others need two lists, else they are a weak sign.
DECISIVE = frozenset({"phishing-filter", "urlhaus-filter", "openphish"})
PLAIN_DOMAIN = re.compile(r"^[a-z0-9][a-z0-9.\-]*\.[a-z0-9-]{2,}$")
RUNNABLE = re.compile(r"\.(exe|scr|bat|cmd|com|pif|js|jse|vbs|vbe|wsf|hta|ps1|msi|lnk|iso|img|jar|docm|xlsm|pptm|dll|cpl|reg)$", re.I)
WEB_ATTACHMENT = re.compile(r"\.(html?|shtml|xhtml|svg|mht|url)$", re.I)
IMAGE_ATTACHMENT = re.compile(r"\.(png|jpe?g|gif|bmp|webp|avif|heic|ico)$", re.I)
ANCHOR = re.compile(r"<a\b[^>]*?\bhref\s*=\s*([\"'])(.*?)\1[^>]*>(.*?)</a\s*>", re.I | re.S)
HREF = re.compile(r"\bhref\s*=\s*([\"'])(https?://[^\"']+)\1", re.I)
TAG = re.compile(r"<[^>]+>")
SHOWN_DOMAIN = re.compile(r"^(?:https?://)?(?:www\.)?([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?:[/:?#]\S*)?$", re.I)
IP_HOST = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$|^\[[0-9a-f:]+\]$", re.I)
AUTH_HEADER = re.compile(r"^authentication-results:(.*(?:\r?\n[ \t].*)*)", re.I | re.M)
REPLY_TO = re.compile(r"^reply-to:(.*(?:\r?\n[ \t].*)*)", re.I | re.M)
ADDRESS = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
# Sending services rewrite links through a tracking domain, so text "example.com" leading to their domain is not fraud.
REDIRECTORS = frozenset({
    "sendgrid.net", "list-manage.com", "mailchimp.com", "mcusercontent.com", "mandrillapp.com", "awstrack.me", "sparkpostmail.com",
    "mailgun.org", "exacttarget.com", "hubspotlinks.com", "hs-sites.com", "klaviyo.com", "klclick.com", "ctrk.klclick.com",
    "customeriomail.com", "braze.com", "safelinks.protection.outlook.com", "outlook.com", "google.com", "linkedin.com",
    "rs6.net", "cmail19.com", "cmail20.com", "createsend.com", "mailjet.com", "sendinblue.com", "brevo.com", "constantcontact.com",
    "salesforce.com", "marketo.com", "mktossl.com", "postmarkapp.com", "mailerlite.com", "beehiiv.com", "substack.com",
    "convertkit-mail.com", "ck.page", "t.co", "lnkd.in", "bit.ly", "urldefense.com", "mimecast.com", "facebook.com", "youtube.com",
})
TRACKING_LABEL = re.compile(r"^(click|clicks|links?|email|e|em|track|trk|go|t|r|url\d*|mail|news|l)\d*\.", re.I)
# Brands often impersonated: the name as shown for the sender → its main domains. A domain starting with "amazon." is fine for Amazon.
BRANDS: dict[str, tuple[re.Pattern[str], frozenset[str]]] = {name: (re.compile(pattern, re.I), frozenset(bases)) for name, pattern, bases in (
    ("paypal", r"\bpay\s?pal\b|باي ?بال", ("paypal.com", "paypal.me")),
    ("apple", r"\b(apple|icloud|itunes|app store)\b|آبل|أبل", ("apple.com", "icloud.com", "me.com", "itunes.com")),
    ("microsoft", r"\b(microsoft|outlook|office ?365|microsoft 365|onedrive|hotmail|windows live)\b|مايكروسوفت",
     ("microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoft365.com", "hotmail.com", "onedrive.com", "sharepoint.com")),
    ("google", r"\b(google|gmail|youtube)\b|جوجل|قوقل", ("google.com", "gmail.com", "googlemail.com", "youtube.com", "accounts.google.com")),
    ("amazon", r"\b(amazon|aws|prime video)\b|أمازون", ("amazon.com", "aws.com", "amazonaws.com", "primevideo.com")),
    ("netflix", r"\bnetflix\b|نتفليكس", ("netflix.com",)),
    ("meta", r"\b(facebook|instagram|whatsapp)\b|فيسبوك|واتساب|انستقرام", ("facebook.com", "facebookmail.com", "meta.com", "instagram.com", "whatsapp.com")),
    ("binance", r"\bbinance\b|بينانس", ("binance.com",)),
    ("github", r"\bgithub\b", ("github.com",)),
    ("dhl", r"\bdhl\b", ("dhl.com", "dhl.de")),
    ("aramex", r"\baramex\b|أرامكس", ("aramex.com",)),
    ("alinma", r"\balinma\b|الإنماء|الانماء", ("alinma.com",)),
    ("alrajhi", r"\bal ?rajhi\b|الراجحي", ("alrajhibank.com.sa",)),
    ("riyadbank", r"\briyad ?bank\b|بنك الرياض", ("riyadbank.com",)),
    ("stc", r"\bstc( ?pay)?\b|إس تي سي", ("stc.com.sa", "stcpay.com.sa")),
    ("absher", r"\babsher\b|أبشر", ("absher.sa", "moi.gov.sa")),
)}
# Big companies' domains are never condemned by a public list: a list mistake there would delete real messages.
TRUSTED_BASES = frozenset({base for _, (_, bases) in BRANDS.items() for base in bases} | {
    "googleapis.com", "gstatic.com", "googleusercontent.com", "google.com.sa", "apple-mapkit.com", "cdn-apple.com",
    "microsoft.net", "msauth.net", "msftauth.net", "azureedge.net", "windows.net", "bing.com", "linkedin.com",
    "fbcdn.net", "cdninstagram.com", "githubusercontent.com", "githubassets.com", "anthropic.com", "claude.ai", "claude.com",
})
HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("i", "l"))

_lock = threading.Lock()
_cache: dict[str, Any] = {"stamp": None, "domains": {}, "urls": {}}  # domain or link → names of its lists


# ---------------------------------------------------------------- Lists
def parse(text: str, kind: str) -> set[str]:
    found: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip().lower()
        if not line or line[0] in "!#":
            continue
        if kind == "urls":
            if line.startswith(("http://", "https://")):
                found.add(normal_url(line))
        else:
            name = line.split()[-1].rstrip(".")
            if PLAIN_DOMAIN.match(name):
                found.add(name)
    found.discard("")
    return found


def normal_url(url: str) -> str:
    """A link for matching: no scheme, no www, no trailing slash, nothing after #."""
    url = html_lib.unescape(str(url or "")).strip().lower().split("#", 1)[0]
    url = re.sub(r"^https?://", "", url)
    url = url.removeprefix("www.")
    return url.rstrip("/")


def _fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "PrivacyProtector"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as reply:
        return reply.read(MAX_BYTES + 1)[:MAX_BYTES].decode("utf-8", "replace")


def _meta() -> dict[str, Any]:
    try:
        return json.loads(META_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def update(names: Any = None, fetch: Callable[[str], str] = _fetch) -> dict[str, str]:
    """Downloads the lists whole. Any failure or odd size keeps the last good copy."""
    LISTS_DIR.mkdir(parents=True, exist_ok=True)
    meta = _meta()
    results: dict[str, str] = {}
    for name in names or SOURCES:
        url, kind, minimum, steady = SOURCES[name]
        row = meta.setdefault(name, {})
        try:
            items = parse(fetch(url), kind)
        except Exception as error:  # noqa: BLE001 - a list is supporting evidence; it brings nothing down
            row["lastError"] = str(error)[:160]
            results[name] = "failed"
            continue
        old = int(row.get("count") or 0)
        if len(items) < minimum or (steady and old and abs(len(items) - old) / old > MAX_CHANGE):
            row["lastError"] = f"unacceptable size: {len(items)} (previous {old})"
            results[name] = "rejected"
            continue
        temporary = LISTS_DIR / f"{name}.tmp"
        temporary.write_text("\n".join(sorted(items)) + "\n", encoding="utf-8", newline="\n")
        temporary.replace(LISTS_DIR / f"{name}.txt")
        row.update(count=len(items), kind=kind, url=url, updatedAt=datetime.now().astimezone().isoformat(timespec="seconds"))
        row.pop("lastError", None)
        results[name] = "updated"
    META_PATH.write_text(json.dumps(meta, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    return results


def age_seconds() -> float:
    stamps = [row.get("updatedAt") for row in _meta().values() if isinstance(row, dict) and row.get("updatedAt")]
    if not stamps:
        return float("inf")
    newest = max(datetime.fromisoformat(item) for item in stamps)
    return (datetime.now().astimezone() - newest).total_seconds()


def _load() -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    files = sorted(LISTS_DIR.glob("*.txt")) if LISTS_DIR.exists() else []
    stamp = tuple((path.name, path.stat().st_mtime_ns) for path in files)
    with _lock:
        if stamp != _cache["stamp"]:
            meta = _meta()
            domains: dict[str, set[str]] = {}
            urls: dict[str, set[str]] = {}
            for path in files:
                name = path.stem
                kind = (meta.get(name) or {}).get("kind") or (SOURCES.get(name, ("", "domains"))[1])
                try:
                    lines = path.read_text(encoding="utf-8").split()
                except OSError:
                    continue
                for line in lines:
                    if kind == "urls":
                        urls.setdefault(line, set()).add(name)
                        host = line.split("/", 1)[0].split(":", 1)[0]
                        if host and not _shared(host):
                            domains.setdefault(host, set()).add(name)
                    elif not _shared(line):
                        domains.setdefault(line, set()).add(name)
            _cache.update(stamp=stamp, domains=domains, urls=urls)
        return _cache["domains"], _cache["urls"]


def _shared(host: str) -> bool:
    """A platform everyone hosts on is not condemned whole for one page; its page is matched by the full link."""
    host = host.lower().removeprefix("www.")
    return host in SHARED_PLATFORMS or base_of(host) == host and shared_platform(host)


def trusted(host: str) -> bool:
    return base_of(host) in TRUSTED_BASES


def listed_host(host: str) -> list[str]:
    """Names of the lists holding the domain or one of its parents (unless it is a shared platform or a big company)."""
    if trusted(host):
        return []
    domains, _ = _load()
    labels = host.lower().rstrip(".").removeprefix("www.").split(".")
    found: set[str] = set()
    for start in range(len(labels) - 1):
        found |= domains.get(".".join(labels[start:]), set())
    return sorted(found)


def listed_url(url: str) -> list[str]:
    if trusted(host_of(url)):
        return []
    _, urls = _load()
    target = normal_url(url)
    if target in urls:
        return sorted(urls[target])
    target = target.split("?", 1)[0]  # the same page with a different visit ID
    while target:
        if target in urls:
            return sorted(urls[target])
        if "/" not in target:
            return []
        target = target.rsplit("/", 1)[0]
    return []


def _decisive(sources: list[str]) -> bool:
    return len(sources) >= 2 or bool(DECISIVE & set(sources))


def start_updates(stop: threading.Event) -> None:
    """One thread updates the lists every 6 hours and checks the need every hour. No PowerShell, no question about a domain."""
    def loop() -> None:
        while not stop.is_set():
            if age_seconds() >= REFRESH_EVERY:
                try:
                    logging.info("threat lists: %s", update())
                except Exception as error:  # noqa: BLE001
                    logging.warning("threat lists: %s", error)
            stop.wait(3600)

    threading.Thread(target=loop, name="mail-threat-lists", daemon=True).start()


# ---------------------------------------------------------------- What is read from the message
def host_of(url: str) -> str:
    rest = re.sub(r"^https?://", "", html_lib.unescape(str(url or "")).strip(), flags=re.I)
    authority = re.split(r"[/?#\\]", rest, maxsplit=1)[0]
    return authority.rsplit("@", 1)[-1].split(":", 1)[0].lower().rstrip(".")


def anchors(html: str, limit: int = 300) -> list[tuple[str, str]]:
    """(link, visible text) for each link, and the text without tags."""
    found = []
    for match in ANCHOR.finditer(html or ""):
        href = html_lib.unescape(match.group(2)).strip()
        if href.lower().startswith(("http://", "https://")):
            text = " ".join(html_lib.unescape(TAG.sub(" ", match.group(3))).split())
            found.append((href, text[:200]))
            if len(found) >= limit:
                break
    return found


def hrefs(html: str, limit: int = 500) -> list[str]:
    return sorted({html_lib.unescape(m.group(2)).strip() for m in HREF.finditer(html or "")})[:limit]


def auth_results(headers: str) -> dict[str, str]:
    """Authentication result from the topmost Authentication-Results header, the one your mail server added."""
    match = AUTH_HEADER.search(headers or "")
    if not match:
        return {}
    text = " ".join(match.group(1).split()).lower()
    return {key: found.group(1) for key in ("dmarc", "spf", "dkim") if (found := re.search(rf"\b{key}=(\w+)", text))}


def reply_to_domain(headers: str) -> str:
    match = REPLY_TO.search(headers or "")
    found = ADDRESS.search(match.group(1)) if match else None
    return found.group(1).lower() if found else ""


# ---------------------------------------------------------------- Signs
def _brand_ok(brand: str, base: str) -> bool:
    bases = BRANDS[brand][1]
    return base in bases or (brand == "amazon" and base.startswith("amazon."))


def claimed_brands(name: str) -> list[str]:
    return [brand for brand, (pattern, _) in BRANDS.items() if pattern.search(name or "")]


def _skeleton(label: str) -> str:
    for fake, real in HOMOGLYPHS:
        label = label.replace(fake, real)
    return label.replace("-", "")


def _distance_one(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        return len(diffs) == 1 or (len(diffs) == 2 and diffs[1] == diffs[0] + 1 and a[diffs[0]] == b[diffs[1]] and a[diffs[1]] == b[diffs[0]])
    short, long_ = sorted((a, b), key=len)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def lookalike(host: str) -> str:
    """The brand the domain imitates (paypa1.com, rnicrosoft-login.com), else empty."""
    base = base_of(host)
    if not base:
        return ""
    label = base.split(".")[0]
    for brand, (_, bases) in BRANDS.items():
        if _brand_ok(brand, base):
            continue
        for real in bases:
            real_label = real.split(".")[0]
            if len(real_label) < 5:
                continue
            if _distance_one(label, real_label) or (
                    _skeleton(label) == _skeleton(real_label) and label != real_label):
                return brand
            # A brand name inside a strange domain with a phishing word: paypal-secure-login.com
            if real_label in label and label != real_label and re.search(r"secure|login|verify|account|update|support|signin|wallet|auth", label):
                return brand
    return ""


def _mismatch(href: str, text: str) -> str:
    """Link text shows one site while it leads to another that is not a tracking service: returns the site shown."""
    shown = SHOWN_DOMAIN.match(text.strip())
    if not shown:
        return ""
    shown_base, target = base_of(shown.group(1)), host_of(href)
    target_base = base_of(target)
    if not shown_base or not target_base or shown_base == target_base:
        return ""
    if target_base in REDIRECTORS or TRACKING_LABEL.match(target) or shared_platform(target):
        return ""
    return shown_base


def inspect_zip(path: Path) -> dict[str, Any]:
    """What is inside an archive without unpacking it: a file that runs, or a password-locked file."""
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()[:2000]
    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError):
        return {}
    return {"runnable": sorted({Path(i.filename).name for i in infos if RUNNABLE.search(i.filename)})[:10],
            "encrypted": any(i.flag_bits & 0x1 for i in infos)}


def signals(mail: dict[str, Any]) -> tuple[list[str], list[tuple[str, int]]]:
    """(conclusive proofs, weak signs with their weights). Nothing of the message text comes back, only the matching names and domains."""
    strong: list[str] = []
    weak: list[tuple[str, int]] = []
    sender = str(mail.get("sender") or "").rsplit("@", 1)[-1].lower() if "@" in str(mail.get("sender") or "") else ""
    sender_base = base_of(sender)
    urls = list(mail.get("urls") or [])
    hosts = sorted({host_of(u) for u in urls} | set(mail.get("links") or []))
    hosts = [h for h in hosts if h]

    # 1) Public lists: a curated list or two lists are conclusive; one other list is a weak sign
    hits: dict[str, set[str]] = {}
    for host in ([sender] if sender else []) + hosts:
        hits.setdefault(host, set()).update(listed_host(host))
    for url in urls:
        hits.setdefault(host_of(url), set()).update(listed_url(url))
    for host, sources in sorted(hits.items()):
        if not sources:
            continue
        label = f"on the list {', '.join(sorted(sources))}: {host}"
        if _decisive(sorted(sources)):
            strong.append(label)
        else:
            weak.append((label, 2))

    # 2) Attachments and the Defender scan
    scan = mail.get("scan") or {}
    for name in scan.get("threats") or []:
        strong.append(f"virus in the attachment according to Defender: {name}")
    for name in scan.get("runnableInside") or []:
        strong.append(f"a file that runs inside the archive: {name}")
    for name in scan.get("encrypted") or []:
        weak.append((f"password-locked archive that cannot be scanned: {name}", 2))
    # An SVG is usually a logo in official mail, so it weighs less than an attached HTML page
    for name in mail.get("attachments") or []:
        if WEB_ATTACHMENT.search(str(name)):
            weak.append((f"web-page attachment: {name}", 1 if str(name).lower().endswith(".svg") else 2))

    # 3) Link tricks
    tricks = sorted({host_of(u) for u in urls if "@" in re.split(r"[/?#]", re.sub(r"^https?://", "", u, flags=re.I), maxsplit=1)[0]})
    for host in tricks[:3]:
        weak.append((f"link with an @ trick leading to {host}", 2))
    ips = sorted({h for h in hosts if IP_HOST.match(h)})
    if ips:
        weak.append((f"link to an IP address: {ips[0]}", 1))
    shown = sorted({s for href, text in mail.get("anchors") or [] if (s := _mismatch(href, text))})
    if shown:
        weak.append((f"link text shows {shown[0]} but leads elsewhere", 1))
    puny = sorted({h for h in ([sender] if sender else []) + hosts if any(part.startswith("xn--") for part in h.split("."))})
    if puny:
        weak.append((f"domain with disguised letters: {puny[0]}", 1))
    looks = sorted({(h, b) for h in ([sender] if sender else []) + hosts if (b := lookalike(h))})
    for host, brand in looks[:2]:
        weak.append((f"domain imitating {brand}: {host}", 2))

    # 4) Sender identity
    auth = mail.get("auth") or {}
    failed = auth.get("dmarc") == "fail" or (auth.get("spf") in {"fail", "softfail"} and auth.get("dkim") in {"fail", "none", None})
    claimed = [b for b in claimed_brands(str(mail.get("senderName") or "")) if sender_base and not _brand_ok(b, sender_base)]
    if claimed and failed:
        strong.append(f"impersonates {claimed[0]} with failed sender authentication")
    elif claimed:
        weak.append((f"named {claimed[0]} but from another domain: {sender_base}", 1))
    elif failed:
        weak.append(("sender authentication failed (" + ", ".join(f"{k}={v}" for k, v in sorted(auth.items())) + ")", 1))
    reply = base_of(str(mail.get("replyTo") or ""))
    if reply and sender_base and reply != sender_base and (claimed or failed):
        weak.append((f"replies go to another domain: {reply}", 1))
    return strong, weak


def judge(mail: dict[str, Any]) -> tuple[str, list[str]]:
    """(danger or suspect or empty, the reasons)."""
    strong, weak = signals(mail)
    reasons = strong + [label for label, _ in weak]
    if strong:
        return "danger", reasons
    if sum(weight for _, weight in weak) >= SUSPECT_SCORE:
        return "suspect", reasons
    return "", reasons


# ---------------------------------------------------------------- Attachment scan
def scan_attachments(item: Any, scanner: Callable[[Path], dict[str, Any]] | None, folder: Path = SCAN_DIR) -> dict[str, Any]:
    """Saves every non-image attachment in a temporary folder, has Defender scan it, looks into archives, then deletes the
    folder. A file that vanishes right after saving was removed by Defender's real-time protection, so it is a virus."""
    found: dict[str, Any] = {"threats": [], "runnableInside": [], "encrypted": [], "scanned": 0}
    attachments = list(getattr(item, "Attachments", None) or [])
    if not attachments:
        return found
    place = folder / uuid.uuid4().hex
    place.mkdir(parents=True, exist_ok=True)
    try:
        for index, attachment in enumerate(attachments[:20]):
            name = str(getattr(attachment, "FileName", "") or f"attachment-{index}")
            if IMAGE_ATTACHMENT.search(name):
                continue
            try:
                if int(getattr(attachment, "Size", 0) or 0) > MAX_ATTACHMENT:
                    continue
            except (TypeError, ValueError):
                pass
            safe = re.sub(r"[^\w.\-]+", "_", name)[-120:] or f"attachment-{index}"
            path = place / f"{index}-{safe}"
            try:
                attachment.SaveAsFile(str(path))
            except Exception as error:  # noqa: BLE001 - Defender may block the write itself
                if "virus" in str(error).lower() or "unwanted" in str(error).lower():
                    found["threats"].append(name)
                continue
            time.sleep(0.5)
            if not path.exists():
                found["threats"].append(name)
                continue
            found["scanned"] += 1
            if scanner:
                try:
                    if (scanner(path) or {}).get("verdict") == "threat":
                        found["threats"].append(name)
                except Exception as error:  # noqa: BLE001 - a failed scan does not stop the mail
                    logging.warning("mail attachment scan: %s", error)
            if path.suffix.lower() == ".zip":
                inside = inspect_zip(path)
                found["runnableInside"] += inside.get("runnable") or []
                if inside.get("encrypted"):
                    found["encrypted"].append(name)
    finally:
        shutil.rmtree(place, ignore_errors=True)
    return found
