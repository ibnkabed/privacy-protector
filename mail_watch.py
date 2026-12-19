"""Outlook Protection: inspects every new message in classic Outlook the moment it arrives.

No 5-minute polling and no PowerShell: a single Python thread in the engine connects to Outlook via COM (pywin32) and sleeps
until Outlook notifies it of a NewMailEx event, consuming nothing between messages. It reads the sender domain, link domains,
attachment names and bulk-mailing headers from the message; the body is neither logged nor sent to any model,
and unknown domains are not probed over the network, because visiting them could tell the sender the message was opened.

The verdicts:
  - danger: the message is removed from Outlook (moved to Deleted Items, then deleted there) without a notification; it stays in the log.
  - suspect: signs of fraud without conclusive proof (mail_threats.py): moved to its account's Junk folder, where it can be restored.
  - promo: an advert or promotion: the envelope is grey.
  - clean: safe and worth reading: the envelope is green.
  - code: safe and carrying a verification code: the envelope is blue and wins over every colour; its "Copy code" item copies
    the newest code and marks that message read without opening it. The code is never stored: it is read at the moment of copying.
The envelope shows while Outlook runs and disappears when Outlook closes.
Outlook is not started from here on its own: if it is not running, the thread waits until it starts.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import mail_images
import mail_inline
import mail_threats

RECENT_LIMIT = 100
OUTLOOK_EXE = r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"
REOPEN_EVERY = 30.0  # two clicks in a row on the closed envelope do not start Outlook twice
# After a start from the envelope, connecting is tried every 3 seconds for three minutes, not every ATTACH_EVERY:
# Outlook registers itself in the COM table only after it has loaded.
REOPEN_POLL, REOPEN_WATCH = 3.0, 180.0
ATTACH_EVERY = 30  # seconds between attempts to connect to Outlook while it is closed (a COM table lookup costs nothing)
UNREAD_EVERY = 60  # seconds between "have the messages been read?" checks while the envelope shows
IDLE_WAIT = 10 * 60  # with no envelope showing, an Outlook event is enough to wake it
CATCH_UP_LIMIT = 100
# NewMailEx does not always arrive with IMAP accounts, and a message may sync late with a receive time older than the last
# one the thread saw. So the sweep goes over every unchecked message of the last two days, on every Inbox addition and
# every ten minutes, not only from the last time it saw.
LATE_WINDOW = 2 * 86400
SWEEP_EVERY = 10 * 60
MWMO_INPUTAVAILABLE = 0x0004  # wakes for a queued message even if it was already "seen" (win32event does not define it)
SYNCHRONIZE = 0x00100000
# After "Copy code" the message is re-checked for this long: an IMAP server sync can make it unread again after marking.
HOLD_READ_FOR = 15 * 60
RULES_VERSION = 12  # raised with every change to the kind rules, so unread messages are judged again
# Attachment names that run with a click: the usual door for viruses in mail.
RISKY_ATTACHMENT = re.compile(r"\.(exe|scr|bat|cmd|com|pif|js|jse|vbs|vbe|wsf|hta|ps1|msi|lnk|iso|img|jar|docm|xlsm|pptm)$", re.I)
# Newsletter and campaign markers in the message header. Only the marker name is stored, not the header text. Sending service markers
# alone (Feedback-ID and X-SG-EID) are insufficient, because security alerts and invoices pass through the same services.
BULK_HEADER = re.compile(r"^(list-unsubscribe|list-id|x-campaign\w*)\s*:"
                         r"|^precedence\s*:\s*(bulk|list|junk)", re.I | re.M)
# The message kind is decided locally without a model (an account service puts List-Unsubscribe in its header too, so a
# confirmation mail must not become an advert because of it). Four layers, the highest wins:
#   1) account, security and money (verification code, e-mail confirmation, password, sign-in, invoice, payment, order): clean even when bulk.
#   2) promotional subject (discount, newsletter, weekly, webinar, hackathon, "now available"), a service outage from a status page,
#      or a task that finished successfully: an advert (outages and successes are not important; a failure is).
#   3) a service or account notice (expiry, quota, subscription, outage, price or terms change, a run or build result, receipt,
#      acceptance or refusal of a request you made): clean.
#   4) otherwise: bulk-mailing headers, tracking links or a marketing sender make it an advert, else it is clean.
# Repository notifications ("[owner/repo]") and run results are not important.
# Only the tag's name is kept, never the text that matched it.
# Codes come before every layer: a message with a PIN, a sign-in or a one-time verification code is always important, even
# from a status page or with bulk headers. A discount or coupon code is not one of them.
CODE_TEXT = re.compile(
    r"(?<!promo )(?<!discount )(?<!coupon )(?<!referral )\b(pin( code| number)?\s*(is|:)?\s*\d{4,8}|(your|new|temporary) pin|pin (code|number)|otp|passcode|one-time (pass)?code"
    r"|(verification|security|login|log-in|sign[- ]?in|access|temporary|auth\w*|confirmation|\d-digit) (code|token)|token:? \d{4,8}"
    r"|your code( is|:)?\s*\d[\d -]{2,8}|code( is:?|:)\s*\d[\d -]{2,8}|\d{3,8} is your|use code \d{3,8})\b"
    r"|رمز (التحقق|التأكيد|الدخول|المرور|التفعيل|سري)|الرمز (المؤقت|السري)|كود (التحقق|التفعيل|الدخول)|الرقم السري"
    r"|كلمة (المرور|السر) (المؤقتة|لمرة واحدة)|(رمز|كود) [^ ]* ?لمرة واحدة", re.I)
# Also in the text, anything affecting the account itself, even if its address is public: Account or data deletion
# or memories, subscription cancellation or renewal, or 'If it wasn't you'. Ads do not contain these phrases.
ACCOUNT_BODY = re.compile(
    r"\b(your (account|subscription|data|memories|photos|files|storage)( and \w+)? (will|is going to|has been|was|is) (be )?"
    r"(deleted|removed|suspended|closed|canceled|cancelled|paused|disabled|locked|expired?)|billing cycle|re-?subscrib|download (my|your) (data|memories)|memories)\b"
    r"|سيتم حذف|على وشك الحذف|حذف حساب|ذكرياتك|تنزيل بياناتك", re.I)
# Three rules come before the layers, after codes and verification alone: an "if this wasn't you" message is never important,
# a policy or terms change from any site or app is not important, and repository messages "[owner/repo]" are not important.
NOT_ME_TEXT = re.compile(r"\b((if )?(this|it) (wasn'?t|was not) you|was (this|it) you|did you just (log|sign))\b|إن لم تكن أنت|إذا لم تكن أنت|لم تكن أنت", re.I)
POLICY_SUBJECT = re.compile(
    r"\b(terms of (service|use)|terms(?! of payment)|privacy (policy|notice)|polic(y|ies)|user agreement|(updates?|changes) to our (terms|policies|policy|agreement))\b"
    r"|الشروط|شروط (الاستخدام|الخدمة)|سياسة الخصوصية|سياسات|بنود (ال)?(خدمة|استخدام)", re.I)
# A reply to a message you wrote (support or a contact form): such replies sometimes carry bulk-mail headers and were
# wrongly filed as adverts.
MONEY_OFFER = re.compile(r"هدية|عروض|عرض (خاص|حصري)|كاش ?باك|\bcashback\b|\d+\s*%\s*off|\b(sale|deals?|coupon|promo(tion)?|gift)\b", re.I)
REPLY_SUBJECT = re.compile(r"^\s*(re|رد|回复)\s*[:：]", re.I)
REPO_SUBJECT = re.compile(r"^(re: )?\[[\w.-]+/[\w.-]+\]", re.I)
FAILURE_SUBJECT = re.compile(r"\b(run failed|failed|failure|errored)\b", re.I)
VERIFY_BODY = re.compile(
    r"\b(confirm (your )?(e-?mail|email address|account|registration|sign[- ]?up)|verify (your )?(e-?mail|email address|account)"
    r"|activate (your )?account|verification code|one-time (pass)?code|reset (your )?password)\b"
    r"|تأكيد (البريد|الحساب|التسجيل)|تفعيل (الحساب|حسابك)|رمز (التحقق|التأكيد)", re.I)
VERIFY_TEXT = re.compile(
    r"\b(verif(y|ication)|confirm (your )?(e-?mail|email address|account|registration|sign[- ]?up)|activate (your )?account"
    r"|one-time (pass)?code|passcode|otp|security code|login code|sign[- ]?in code|reset (your )?password|password (reset|change|was changed|expir))"
    r"|رمز (التحقق|التأكيد|الدخول)|تأكيد (البريد|الحساب|التسجيل)|تفعيل (الحساب|حسابك)|كلمة (المرور|السر)", re.I)
SECURITY_SUBJECT = re.compile(
    r"\b(new (sign[- ]?in|login|device)|(sign[- ]?in|login) (from|attempt|activity|alert)|security (alert|notice)|two-(factor|step)|2fa"
    r"|norton family|family (report|link)|is your (verification |one-time |security |\d-digit )?(code|passcode)|your (new )?password|sign in by|code \d{4,8}|\d{4,8} is your"
    r"|recovery|log(ged)? ?(in|into) .{0,30}(near|with a code|new device)|security (update|issue|vulnerabilit\w*|advisory|disclosures?)|account (creation|details|deletion|status)|(oauth|third-party) app|app\(s\) connected|new (trusted )?device|passkey)\b"
    r"|تسجيل (الدخول|دخول)|تنبيه أمني|كلمة (السر|سر)|التحقق بخطوتين|بيانات حسابك|تم إنشاء حسابك|إنشاء الحساب", re.I)
MONEY_SUBJECT = re.compile(
    r"\b(receipt|invoice|payment (received|failed|declined|due|confirm)|your order|order (#|no\.?|number|confirm|shipped)"
    r"|has shipped|out for delivery|(has been|was) delivered|refund|payment (failure|.{0,30}unsuccessful)|purchase|letter"
    r"|check-?in|boarding pass|itinerary|e-?ticket|reservation|booking (confirm\w*|reference)"
    r"|order \d{6,}|orders? confirmed|package \w*\d\w*|awaiting payment|left (the )?(warehouse|departure)|sorting cent(er|re)"
    r"|being packed|in transit|arrived at|picked up)\b"
    r"|فاتورة|إيصال|الدفع|طلبك|تم الشحن|استرداد|خصم مبلغ|شراء|حوالة|كشف (ال)?حساب|حجزك|الحجز|خطاب", re.I)
PROMO_SUBJECT = re.compile(
    r"\d+\s*%\s*off|\b(sale|deals?|discount|coupon|promo(tion)?|special offer|newsletter|weekly|monthly|digest|roundup|recap"
    r"|wrapped|webinar|hackathons?|livestream|don'?t miss|last chance|limited time|free trial|introducing|now available"
    r"|is now|new features?|what'?s new|tips|product updates?)\b"
    r"|لا تفوت|اربح|فرصتك|جوائز|مسابقة|سحب على|خلك حاضر|احذر|الاحتيال|ثمن بياناتك"
    r"|خصم|تخفيض|عرض (خاص|حصري)|نشرة|لفترة محدودة|جديدنا|كن واعي|توعية|نصيحة|نصائح|عروض|هدية|احصل على|(^|\s)جرّ?ب(\s|$)", re.I)
NOTICE_SUBJECT = re.compile(
    r"\b(expir(es|ed|ing|ation)|suspend(ed)?|quota|used up|limit reached|billing|renew(al|s)?|subscription|action required"
    r"|pricing changes?|changes to|notice|finish setting up"
    r"|run failed|(build|workflow|job|deploy(ment)?|pipeline|check|notebook) (failed|errored)"
    r"|(pull request|issue|review) (opened|closed|merged|requested)|action needed|turned off|(permanently )?deleted in \d|credits? (was|were) added"
    r"|(low|insufficient) balance|balance low|complaints?|ticket|updates? to .{0,40}your account"
    r"|submitted|(request|application|submission) (has been |was |is )?(received|accepted|approved|rejected|declined)|we('ve| have) received your"
    r"|your .{0,40}\bapplication|deprecat\w*|decommission\w*|retire(ment|ments|d|s)?|sunset(ting)?|end of life"
    r"|ends? (today|tomorrow|soon|this week(end)?)|delete your data|data deletion|account deletion)\b|\[incident:"
    r"|ينتهي|انتهاء|تعليق|الحصة|اشتراكك|إجراء مطلوب|عطل|تحديث هام|إشعار هام|إيقاف|الشكاوى|شكوى|تذكرة"
    r"|(تم|تمّ) (استلام|تقديم|قبول|رفض) طلب|استلمنا طلبك", re.I)
STATUS_SUBJECT = re.compile(
    r"\b(incident -|elevated errors|error rates|degraded|outage|downtime|(scheduled )?maintenance|service restoration"
    r"|run (succeeded|cancell?ed)|(build|workflow|job|deploy(ment)?|pipeline|check|notebook) (succeeded|passed|cancell?ed|completed|finished))\b", re.I)
KAGGLE_DONE = re.compile(r"\bnotebook\b.{0,40}\b(finished|completed|succeeded|failed|errored)\b|\b(kernel|notebook) (run|version)\b", re.I)
STATUS_SENDER = re.compile(r"(^|[.@])(statuspage\.io|incident\.io)$|@status\.", re.I)
MARKETING_SENDER = re.compile(r"^(newsletters?|news|marketing|promo(tions)?|offers?|deals|hello|team|community|events?|updates|info|digest)$", re.I)
MARKETING_SUBDOMAIN = re.compile(r"^(e|em|email|news|newsletter|marketing|info|go|promo|campaign)\d*\.", re.I)
HEADERS_PROP = "http://schemas.microsoft.com/mapi/proptag/0x007D001F"  # PR_TRANSPORT_MESSAGE_HEADERS
LINK_DOMAIN = re.compile(r"https?://([A-Za-z0-9.-]+)")
INBOX, DELETED, JUNK = 6, 3, 23
# Verification-code extraction (the blue envelope and copying the code without opening the message). Formats as found in
# real mail: "Your code is: 123456", "123456 is your …", "code: 123 456", "رمز التحقق: 123456", and a letters-and-digits
# code such as "access token is: 4ABC…". The number is taken after the code word, never from a link; a booking PIN,
# a user number or a ticket number is not a verification code.
DIGITS = r"(\d{3}[ -]\d{3}|\d{4,8})(?![\w/.@-]*\w)"
MIXED = r"((?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{6,24})(?![\w/.@-]*\w)"
# The code word itself, not a postal code or a coupon (a shipping mail with "Zip code: 123456" almost counted as a code)
NOT_OTP = r"(?<!zip )(?<!postal )(?<!promo )(?<!discount )(?<!coupon )(?<!referral )(?<!gift )(?<!voucher )(?<!promotional )"
OTP_WORD = (r"(\b(one-time |single-use |verification |security |login |log-in |sign[- ]?in |access |confirmation |auth\w* "
            r"|temporary |\d-digit )?" + NOT_OTP + r"(code|passcode|otp|pin|token)\b"
            r"|رمز (التحقق|التأكيد|الدخول|التفعيل)|كود (التحقق|التفعيل|الدخول)|كلمة المرور لمرة واحدة)")
# A letters-and-digits code is taken only after an explicit label ("access token is: …"), so "use code SAVE20" is a coupon
STRONG_WORD = (r"\b((one-time|single-use|verification|security|login|log-in|sign[- ]?in|access|confirmation|auth\w*|temporary) "
               r"(code|token|passcode)|passcode|otp)\b")
CODE_SUBJECT = re.compile(r"(?<![\w-])(\d{4,8}) (is|هو) |" + OTP_WORD + r"[^\d<>]{0,25}?[:：]?\s*(?<![\w-])" + DIGITS, re.I)
CODE_NEAR = re.compile(OTP_WORD + r"[^\d<>\n]{0,40}?(?<![\w-])" + DIGITS, re.I)
CODE_MIXED = re.compile(STRONG_WORD + r"[^<>\n]{0,25}?[:：]\s*" + MIXED, re.I)
# A code alone on its line under the explanation, when the subject is about a code or verification
CODE_ALONE = re.compile(r"^[ \t]*(\d{3}[ -]\d{3}|\d{4,8})[ \t]*\r?$", re.M)
URL_TEXT = re.compile(r"<[^>]*>|https?://\S+")


def extract_code(subject: str, body: str) -> str:
    """The verification code in the message, or empty. Subject first, then body. Digits come back without spaces or dashes."""
    def tidy(token: str) -> str:
        return re.sub(r"[ -]", "", token) if re.fullmatch(r"\d{3}[ -]\d{3}", token) else token

    subject, body = str(subject or ""), str(body or "")
    match = CODE_SUBJECT.search(subject)
    if match:
        return tidy(match.group(1) or match.group(match.lastindex))
    text = URL_TEXT.sub(" ", body)
    for pattern in (CODE_NEAR, CODE_MIXED):
        match = pattern.search(text)
        if match:
            return tidy(match.group(match.lastindex))
    if CODE_TEXT.search(subject) or VERIFY_TEXT.search(subject):
        alone = CODE_ALONE.search(text)
        if alone:
            return tidy(alone.group(1))
    return ""
MAIL_CLASS = 43


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _epoch(value: str) -> float:
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except (TypeError, ValueError):
        return 0.0


def _local(value: Any) -> datetime:
    """Outlook time is local time, sometimes tagged by pywin32 with a timezone; compared without timezone."""
    if isinstance(value, datetime):
        return value.replace(tzinfo=None)
    try:
        return datetime.fromisoformat(str(value)).replace(tzinfo=None)
    except (TypeError, ValueError):
        return datetime.min


def _template(subject: str) -> str:
    """Address without numbers and IDs: Single-thread messages ('Your project X closed') appear to the user as a single message."""
    return re.sub(r"[\w-]*\d[\w-]*", "#", str(subject or "")).strip().casefold()


def sender_domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip().lower().rstrip(".") if "@" in address else ""


def bulk_markers(headers: str) -> list[str]:
    return sorted({m.group(0).split(":")[0].strip().lower() for m in BULK_HEADER.finditer(headers or "")})


def body_markers(text: str) -> list[str]:
    """'Verify' tag in the message body, like a 'Confirm Email' button under a 'Hello' subject. The text is read here then skipped."""
    text = text or ""
    return ([name for name, pattern in (("code", CODE_TEXT), ("verify", VERIFY_BODY), ("account", ACCOUNT_BODY), ("notme", NOT_ME_TEXT))
             if pattern.search(text)])


def mail_kind(mail: dict[str, Any]) -> tuple[str, str]:
    """Non-dangerous message type with its four layers: (clean or promo, the tag), and empty ones are decided by bulk sending tags."""
    subject = str(mail.get("subject") or "")
    address = str(mail.get("sender") or "").lower()
    if CODE_TEXT.search(subject) or "code" in (mail.get("body") or []):
        return "clean", "Login or verification code"
    if REPO_SUBJECT.search(subject):
        return ("clean", "Repository failure") if FAILURE_SUBJECT.search(subject) else ("promo", "Repository notification")
    if sender_domain(address).endswith("github.com") and FAILURE_SUBJECT.search(subject):
        return "clean", "Repository run failure"
    if VERIFY_TEXT.search(subject):
        return "clean", "verification subject"
    if "verify" in (mail.get("body") or []):
        return "clean", "verification text"
    if REPLY_SUBJECT.search(subject):
        return "clean", "reply to your message"
    if NOT_ME_TEXT.search(subject):
        return "promo", "if this wasn't you"
    if POLICY_SUBJECT.search(subject):
        return "promo", "policy or terms change"
    # An invoice, cancelled subscription, or service notice remains important even if the sender tags it with 'if this wasn't you'
    if MONEY_SUBJECT.search(subject):
        # "A guaranteed gift with every international transfer": an offer worded with money,
        # while a bank alert about an amount deducted is a withdrawal, not a discount, so it is not an offer
        return ("promo", "money-worded offer") if MONEY_OFFER.search(subject) else ("clean", "money subject")
    if "account" in (mail.get("body") or []):
        return "clean", "account-related text"
    notice = bool(NOTICE_SUBJECT.search(subject)) and not PROMO_SUBJECT.search(subject)
    if "notme" in (mail.get("body") or []) and not notice:
        return "promo", "if this wasn't you"
    if SECURITY_SUBJECT.search(subject):
        return "clean", "security subject"
    # Kaggle notebook expiration is important, not promotional, while other task successes remain announcements
    if "kaggle" in address and KAGGLE_DONE.search(subject):
        return "clean", "Kaggle notebook expired"
    if STATUS_SENDER.search(address) or STATUS_SUBJECT.search(subject):
        return "promo", "service outage or completed task"
    if PROMO_SUBJECT.search(subject):
        return "promo", "promotional subject"
    if NOTICE_SUBJECT.search(subject):
        return "clean", "service notification"
    local, _, domain = address.partition("@")
    if MARKETING_SENDER.match(local) or MARKETING_SUBDOMAIN.match(domain):
        return "promo", "marketing sender"
    return "", ""


def assess_mail(mail: dict[str, Any], verdict: Callable[[str], str]) -> dict[str, Any]:
    """The message verdict and its reason:
    - danger: an attachment that runs with a click, a sender domain the app blocks, or conclusive proof from the fraud and
      virus detector (a phishing or malware list, a virus in an attachment, a known brand impersonated with failed authentication).
    - suspect: weak signs of fraud adding up to 2 or more (mail_threats.judge).
    - promo and clean: by the mail_kind layers, then bulk headers or blocked tracking links make an advert, else clean."""
    sender = sender_domain(str(mail.get("sender") or ""))
    links = sorted({d for d in mail.get("links") or [] if d and d != sender})
    trackers = [d for d in links if verdict(d) == "red"]
    sender_bad = bool(sender) and verdict(sender) == "red"
    risky = [name for name in mail.get("attachments") or [] if RISKY_ATTACHMENT.search(str(name))]
    bulk = [str(m) for m in mail.get("bulk") or []]
    reasons = [f"Executable attachment: {name}" for name in risky] + ([f"Sender domain blocked: {sender}"] if sender_bad else [])
    threat, threat_reasons = mail_threats.judge(mail)
    reasons += threat_reasons
    kind, why = mail_kind(mail)
    level = "danger" if risky or sender_bad or threat == "danger" else threat or kind or ("promo" if trackers or bulk else "clean")
    if why and level not in ("danger", "suspect"):
        reasons.append(why)
    if bulk:
        reasons.append("Bulk send: " + ", ".join(bulk))
    if trackers:
        reasons.append(f"Blocked tracking links: {len(trackers)}")
    return {"at": mail.get("at", ""), "subject": str(mail.get("subject") or "")[:160], "sender": str(mail.get("sender") or ""),
            "domains": len(links) + (1 if sender else 0), "trackers": trackers[:20], "risky": risky, "verdict": level, "reasons": reasons}


def read_item(item: Any) -> dict[str, Any] | None:
    """Extracts data from an Outlook message. Body is read here to extract link domains, then discarded."""
    if getattr(item, "Class", 0) != MAIL_CLASS:
        return None
    sender = str(item.SenderEmailAddress or "")
    if item.SenderEmailType == "EX":
        try:
            user = item.Sender.GetExchangeUser()
            sender = str(user.PrimarySmtpAddress) if user else sender
        except Exception:  # noqa: BLE001 - Exchange sender without SMTP address remains as is
            pass
    try:
        headers = str(item.PropertyAccessor.GetProperty(HEADERS_PROP) or "")
    except Exception:  # noqa: BLE001 - some accounts do not save headers
        headers = ""
    html = str(item.HTMLBody or "")
    links = sorted({d.lower() for d in LINK_DOMAIN.findall(html)})
    # Full links, their texts and authentication results are for the detector alone, in memory; never logged (mail_threats.py)
    return {"id": str(item.EntryID), "at": _local(item.ReceivedTime).isoformat(), "subject": str(item.Subject or ""),
            "sender": sender, "senderName": str(getattr(item, "SenderName", "") or ""), "links": links,
            "urls": mail_threats.hrefs(html), "anchors": mail_threats.anchors(html), "auth": mail_threats.auth_results(headers),
            "replyTo": mail_threats.reply_to_domain(headers), "attachments": [str(a.FileName) for a in item.Attachments],
            "bulk": bulk_markers(headers), "body": body_markers(str(item.Body or "")), "unread": bool(item.UnRead),
            # Whether it carries a verification code; the code itself is never stored or logged
            "otp": bool(extract_code(str(item.Subject or ""), str(item.Body or ""))),
            "images": sorted(mail_images.content_hosts(html))}


# Fewer connected inboxes than this shows an orange envelope
EXPECTED_INBOXES = 1


def all_inboxes(namespace: Any) -> list[Any]:
    """The Inbox of every store in Outlook; a store without an Inbox (an archive file) is skipped."""
    boxes = []
    for store in namespace.Stores:
        try:
            boxes.append(store.GetDefaultFolder(INBOX))
        except Exception:  # noqa: BLE001 - a data file without an Inbox
            continue
    return boxes


def junk_item(namespace: Any, entry_id: str) -> None:
    """A suspect message goes to the Junk folder of its own account, so it can be restored if the detector was wrong."""
    item = namespace.GetItemFromID(entry_id)
    try:
        junk = item.Parent.Store.GetDefaultFolder(JUNK)
    except Exception:  # noqa: BLE001 - an account without a Junk folder: the default account's folder
        junk = namespace.GetDefaultFolder(JUNK)
    item.Move(junk)


def remove_item(namespace: Any, entry_id: str) -> None:
    """Removes the message as Norton used to quarantine it: to Deleted Items, then permanently deleted, so it doesn't remain in Outlook."""
    moved = namespace.GetItemFromID(entry_id).Move(namespace.GetDefaultFolder(DELETED))
    moved.Delete()


CLIP_TIMEOUT = 10


def set_clipboard(text: str) -> None:
    """Text to the Windows clipboard through a hidden clip.exe in its own process, not from inside the engine.

    Writing with win32clipboard inside the engine failed here (OpenClipboard without a window, then SetClipboardData
    "The handle is invalid") and could hang; once its failure path corrupted the engine's memory and took DNS down with it.
    So the clipboard now lives outside the engine, and its failure or hang never goes beyond the clip process and its
    timeout."""
    import subprocess

    import hidden_window

    # The code is Latin letters and digits, so it is sent as ASCII: utf-16 would leave a hidden BOM before the code
    data = text.encode("ascii") if text.isascii() else text.encode("utf-16")
    done = subprocess.run(["clip"], input=data, creationflags=subprocess.CREATE_NO_WINDOW,
                          startupinfo=hidden_window.startupinfo(), timeout=CLIP_TIMEOUT, check=False,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if done.returncode != 0:
        raise OSError(f"clip exit {done.returncode}")


def _start_outlook(path: str) -> None:
    """Starts Outlook as the Start menu does (ShellExecute), without PowerShell or a helper window."""
    os.startfile(path)  # noqa: S606 - a known program by its path, on your click


def outlook_pid() -> int:
    """The OUTLOOK.EXE process ID or 0: process IDs, then each one's name, without a full snapshot or PowerShell.
    Called only every ATTACH_EVERY, while Outlook is not registered in the COM table."""
    if os.name != "nt":
        return 0
    import ctypes

    kernel, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
    kernel.OpenProcess.restype = ctypes.c_void_p
    pids, got = (ctypes.c_uint32 * 8192)(), ctypes.c_uint32(0)
    if not psapi.EnumProcesses(ctypes.byref(pids), ctypes.sizeof(pids), ctypes.byref(got)):
        return 0
    name = ctypes.create_unicode_buffer(1024)
    for pid in pids[:got.value // 4]:
        handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            continue
        try:
            size = ctypes.c_uint32(len(name))
            if (kernel.QueryFullProcessImageNameW(ctypes.c_void_p(handle), 0, name, ctypes.byref(size))
                    and name.value.lower().endswith("\\outlook.exe")):
                return int(pid)
        finally:
            kernel.CloseHandle(ctypes.c_void_p(handle))
    return 0


def outlook_handle() -> Any:
    """A wait handle for the connected Outlook process (signalled when it dies), or None. Opened once per connection."""
    pid = outlook_pid()
    if not pid:
        return None
    try:
        import win32api

        return win32api.OpenProcess(SYNCHRONIZE, False, pid)
    except Exception:  # noqa: BLE001 - without a handle, Quit alone is left, as before
        return None


class _AppEvents:
    watch: "MailWatch"

    def OnNewMailEx(self, ids):  # noqa: N802 - Outlook event name
        self.watch.pending.extend(i for i in str(ids).split(",") if i)

    def OnQuit(self):  # noqa: N802
        self.watch.quit = True


class _InboxEvents:
    watch: "MailWatch"

    def OnItemChange(self, item):  # noqa: N802 - Read a changed message
        self.watch.dirty = True

    def OnItemRemove(self):  # noqa: N802
        self.watch.dirty = True

    def OnItemAdd(self, item):  # noqa: N802 - arrives with IMAP sync when NewMailEx is missed
        self.watch.sweep = True


class MailWatch:
    def __init__(self, directory: Path, verdict: Callable[[str], str], badge: Callable[[str | None, str], None] | None = None,
                 on_images: Callable[[list[str]], None] | None = None, blocked: Callable[[str], bool] | None = None,
                 scanner: Callable[[Path], dict[str, Any]] | None = None):
        self.state_path = Path(directory) / "mail-watch.json"
        self.events_path = Path(directory) / "mail-watch-events.ndjson"
        # Envelope click log: what was opened, whether it
        # was the same message again (bug) or another message with the same subject after stripping numbers (series), and whether the previous one remained unread.
        self.clicks_path = Path(directory) / "mail-watch-clicks.ndjson"
        self._last_click: dict[str, str] = {}
        self.verdict = verdict
        self.scanner = scanner  # Defender scan of an attachment saved temporarily (DefenderBridge.scan_file)
        self.badge = badge
        self.on_images = on_images  # new content image hosts: unblocked so the images show
        # A blocked host is never fetched from to embed an image: images show and the block stays
        self.blocked = blocked or (lambda host: verdict(host) == "red")
        self.links: Any = None  # mail_links.LinkGate, set by the engine
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.since = ""
        self.state = {"outlook": "unknown", "lastRunAt": "", "error": "", "checked": 0}
        self.recent: deque[dict[str, Any]] = deque(maxlen=RECENT_LIMIT)
        self.seen: deque[str] = deque(maxlen=2000)
        self.unread: dict[str, str] = {}  # Checked unread messages: ID -> verdict
        self.pending: deque[str] = deque()
        self.dirty = False
        self.sweep = False
        self.quit = False
        self.show = False
        self.copy = False
        self.sync = False
        self.last_sync = ""  # time of the last "Update mail accounts", shown in the envelope tooltip
        self.hold_read: dict[str, float] = {}  # code messages already copied: ID → last moment to re-check
        self._painted: tuple | None = None
        self._wake = None
        self._outlook_pid = 0  # the Outlook process seen on the previous try while it was not in the COM table
        self._reopened_at = -1e9
        self._load()

    def _load(self) -> None:
        try:
            payload = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        self.since = payload.get("since", "")
        self.state.update(payload.get("state") or {})
        self.recent.extend(payload.get("recent") or [])
        self.seen.extend(payload.get("seen") or [])
        self.unread.update(payload.get("unread") or {})

    def save(self) -> None:
        with self.lock:
            text = json.dumps({"since": self.since, "state": self.state, "recent": list(self.recent), "seen": list(self.seen),
                               "unread": self.unread}, ensure_ascii=False, indent=1)
        temp = self.state_path.with_suffix(".tmp")
        temp.write_text(text + "\n", encoding="utf-8")
        os.replace(temp, self.state_path)

    def _keep_images(self, hosts: Any) -> None:
        """Images from safe messages appear: their hosts are recorded so they are not blocked."""
        try:
            new = mail_images.record(set(hosts))
            if new and self.on_images:
                self.on_images(new)
        except Exception as error:  # noqa: BLE001 - recording failure does not stop mail scanning
            logging.warning("mail images: %s", error)

    def handle(self, mails: list[dict[str, Any]], remove: Callable[[str], None],
               inline: Callable[[str], int] | None = None, scan: Callable[[str], dict[str, Any]] | None = None,
               junk: Callable[[str], None] | None = None, links: Callable[[str], int] | None = None) -> list[dict[str, Any]]:
        """Judges every message not yet seen, removes the dangerous ones, moves the suspect ones to Junk, embeds in the
        others the images Outlook does not draw, and logs each verdict as a line. Returns what was judged."""
        found = []
        for mail in mails:
            if not mail or not mail.get("id") or mail["id"] in self.seen:
                continue
            self.seen.append(mail["id"])
            if scan and any(not mail_threats.IMAGE_ATTACHMENT.search(str(n)) for n in mail.get("attachments") or []):
                try:
                    mail["scan"] = scan(mail["id"])
                except Exception as error:  # noqa: BLE001 - a failed attachment scan does not stop the verdict
                    logging.warning("mail scan: %s", error)
            result = assess_mail(mail, self.verdict)
            if (mail.get("scan") or {}).get("scanned"):
                result["scanned"] = mail["scan"]["scanned"]
            if result["verdict"] == "danger":
                try:
                    remove(mail["id"])
                    result["removed"] = True
                except Exception as error:  # noqa: BLE001 - failed removal is logged and does not show envelope
                    result.update(removed=False, removeError=str(error)[:200])
            elif result["verdict"] == "suspect":
                try:
                    if junk:
                        junk(mail["id"])
                    result["junked"] = bool(junk)
                except Exception as error:  # noqa: BLE001 - it stays in the Inbox without an envelope
                    result.update(junked=False, junkError=str(error)[:200])
            else:
                if result["verdict"] == "clean" and mail.get("otp"):
                    result["otp"] = True
                if mail.get("unread", True):
                    self.unread[mail["id"]] = "code" if result.get("otp") else result["verdict"]
                self._keep_images(mail.get("images") or ())
                if inline:
                    try:
                        result["inlined"] = inline(mail["id"])
                    except Exception as error:  # noqa: BLE001 - embedding failed: the message stays as it arrived
                        result["inlineError"] = type(error).__name__
                if links:   # links that pass through a blocked host: their destination or the click pass (mail_links.py)
                    try:
                        result["links"] = links(mail["id"])
                    except Exception as error:  # noqa: BLE001 - links stay as they arrived
                        result["linksError"] = type(error).__name__
            found.append(result)
            with self.lock:
                self.recent.appendleft(result)
            with self.lock, self.events_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"checkedAt": _now_iso(), **result}, ensure_ascii=False) + "\n")
            if str(mail.get("at") or "") > self.since:
                self.since = str(mail["at"])
        if found:
            self.state.update(lastRunAt=_now_iso(), checked=int(self.state.get("checked", 0)) + len(found))
            self.save()
        return found

    def badge_state(self) -> tuple[str | None, str]:
        """Blue wins over every colour (a code waiting), then green: one clean message is worth opening even among adverts,
        then silver grey for adverts and what is not worth reading. The white envelope shows whenever Outlook runs with
        nothing new, and disappears when it closes."""
        # Orange is a note about Outlook itself or its accounts: Outlook closed and needing a restart, or an account link
        # problem.
        outlook = self.state.get("outlook")
        if outlook == "closed":
            return "orange", "Outlook is closed: click the envelope to open it"
        if outlook == "error":
            return "orange", "Problem connecting to Outlook: " + str(self.state.get("error", ""))[:120]
        if outlook != "running":
            return None, ""
        issue = str(self.state.get("accountIssue") or "")
        codes = sum(v == "code" for v in self.unread.values())
        clean = sum(v == "clean" for v in self.unread.values())
        promo = len(self.unread) - clean - codes
        parts = (([f"Verification code: {codes}"] if codes else []) + ([f"Clean mail: {clean}"] if clean else [])
                 + ([f"Ads: {promo}"] if promo else []))
        if codes:
            return "blue", ", ".join(parts + ([issue] if issue else []))
        if issue:
            return "orange", ", ".join([issue] + parts)
        # Green: clean mail worth opening
        return ("green" if clean else "gray" if promo else "white"), ", ".join(parts) or "No new mail"

    def sync_tip(self) -> str:
        """The envelope tooltip on hover: the last account update alone; it survives an engine restart."""
        if not self.last_sync:
            try:
                rows = [json.loads(line) for line in self.clicks_path.read_text(encoding="utf-8").splitlines()
                        if '"send-receive-all"' in line]
                if rows:
                    when = datetime.fromisoformat(rows[-1]["at"])
                    self.last_sync = when.strftime("%H:%M" if when.date() == datetime.now().date() else "%Y-%m-%d %H:%M")
            except (OSError, ValueError, KeyError):
                pass
        return f"Accounts last updated {self.last_sync}" if self.last_sync else "Accounts not updated yet"

    def paint(self) -> None:
        level, tip = self.badge_state()
        # An orange tooltip shows its cause; any other shows the last account update
        painted = (level, tip if level == "orange" else self.sync_tip())
        if painted != self._painted and self.badge:
            self._painted = painted
            try:
                self.badge(*painted)
            except Exception as error:  # noqa: BLE001 - envelope does not crash scanning
                logging.debug("mail badge: %s", error)

    def request_show(self, start: Callable[[str], Any] | None = None, pid_of: Callable[[], int] | None = None) -> bool:
        """Envelope click: opens the Inbox in Outlook from the Outlook thread itself. The orange envelope of a closed
        Outlook starts it with the same click, from the click's thread so its window comes forward, then the mail
        thread connects at once. Returns True if Outlook was started now."""
        started = False
        if self.state.get("outlook") in {"closed", "error"} and time.monotonic() - self._reopened_at >= REOPEN_EVERY \
                and not (pid_of or outlook_pid)():
            self._reopened_at = time.monotonic()
            try:
                (start or _start_outlook)(OUTLOOK_EXE if Path(OUTLOOK_EXE).exists() else "outlook.exe")
                started = True
                logging.info("mail: Outlook started from the envelope click")
            except OSError as error:
                logging.warning("mail: Outlook start failed: %s", error)
        self.show = not started   # after a start, Outlook's own window is enough, so the Inbox is not opened twice
        self._signal()
        return started

    def request_copy(self) -> None:
        """"Copy code" in the blue envelope's menu: copied from the Outlook thread itself."""
        self.copy = True
        self._signal()

    def request_sync(self) -> None:
        """"Update mail accounts" in the envelope menu: Send/Receive All Folders like F9, from the Outlook thread itself."""
        self.sync = True
        self._signal()

    def send_receive(self, namespace: Any) -> None:
        """Send/Receive All Folders (F9) for every Outlook account, without a progress window, then a sweep of what arrived."""
        try:
            namespace.SendAndReceive(False)
        except Exception:
            self._account_issue("Could not update the accounts: reconnect them in Outlook")
            raise
        self._account_issue(self._stores_issue(namespace))
        self.sweep = self.dirty = True
        # A visible trace: the last update time in the envelope tooltip and a line in the click log
        self.last_sync = datetime.now().strftime("%H:%M")
        with self.lock, self.clicks_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"at": _now_iso(), "opened": "send-receive-all", "stores": int(namespace.Stores.Count)},
                                    ensure_ascii=False) + "\n")
        logging.info("mail sync: send/receive all requested")

    def copy_code(self, namespace: Any, put: Callable[[str], None] | None = None) -> bool:
        """Copies the code of the newest unread code message to the clipboard and marks it read without opening it.
        Older ones stay blue until copied or read. The code is never written to a log or a file."""
        put = put or set_clipboard
        for entry_id in reversed([e for e, level in self.unread.items() if level == "code"]):
            try:
                item = namespace.GetItemFromID(entry_id)
                code = extract_code(str(item.Subject or ""), str(item.Body or ""))
            except Exception:  # noqa: BLE001 - a message deleted or moved: the one before it is tried
                self.unread.pop(entry_id, None)
                continue
            if not code:
                self.unread[entry_id] = "clean"
                continue
            try:
                put(code)
            except Exception as error:  # noqa: BLE001 - not copied: it stays blue and unread to be tried again
                logging.warning("mail copy: clipboard %s", type(error).__name__)
                return True  # the interface is not opened instead of copying
            code = ""
            try:
                item.UnRead = False
                item.Save()
            except Exception as error:  # noqa: BLE001 - the code was copied even if the mark failed
                logging.debug("mail mark read: %s", error)
            self.unread.pop(entry_id, None)
            self.hold_read[entry_id] = time.monotonic() + HOLD_READ_FOR
            self.save()
            with self.lock, self.clicks_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"at": _now_iso(), "opened": "code-copied", "subject": str(item.Subject or "")[:160],
                                         "sender": str(item.SenderEmailAddress or "")}, ensure_ascii=False) + "\n")
            return True
        self.save()
        return False

    def keep_read(self, namespace: Any) -> int:
        """A code message whose code was copied stays read: on an IMAP account the server sync may wipe the mark and make
        it unread again in Outlook. So it is re-checked until HOLD_READ_FOR and marked again if needed. Returns how many."""
        now, fixed = time.monotonic(), 0
        for entry_id, until in list(self.hold_read.items()):
            if now > until:
                self.hold_read.pop(entry_id, None)
                continue
            try:
                item = namespace.GetItemFromID(entry_id)
                if item.UnRead:
                    item.UnRead = False
                    item.Save()
                    fixed += 1
            except Exception:  # noqa: BLE001 - deleted or moved: no need to re-check it
                self.hold_read.pop(entry_id, None)
        if fixed:
            logging.info("mail copy: re-marked %d code mail(s) read", fixed)
        return fixed

    def _signal(self) -> None:
        if self._wake is not None:
            import win32event

            win32event.SetEvent(self._wake)

    def _wait(self, seconds: float, outlook: Any = None) -> None:
        """Sleeps until a Windows message (an Outlook event), a wake-up, the Outlook process dying, or the timeout, at no cost.

        Outlook calls our event handler through a message in this thread's queue. Waiting without MWMO_INPUTAVAILABLE did
        not wake for a message already "seen" but not handled, so the thread slept up to IDLE_WAIT while Outlook waited for
        it and froze when a message was opened. So messages are handled first and the wait uses that flag. A forced
        Outlook exit sends no Quit, so the envelope looked "running" for up to 10 minutes; the Outlook process handle in
        the same wait now wakes it at once."""
        import pythoncom
        import win32event

        pythoncom.PumpWaitingMessages()
        handles = [self._wake] + ([outlook] if outlook is not None else [])
        result = win32event.MsgWaitForMultipleObjectsEx(handles, int(seconds * 1000), win32event.QS_ALLINPUT,
                                                         MWMO_INPUTAVAILABLE)
        if outlook is not None and result == win32event.WAIT_OBJECT_0 + 1:
            self.quit = True
        elif result == win32event.WAIT_OBJECT_0 + len(handles):
            pythoncom.PumpWaitingMessages()

    def _attach_wait(self) -> float:
        """Delay before the next connection attempt: short after a start from the envelope, else ATTACH_EVERY."""
        return REOPEN_POLL if time.monotonic() - self._reopened_at < REOPEN_WATCH else ATTACH_EVERY

    def _stores_issue(self, namespace: Any) -> str:
        """Account links: Outlook offline, or fewer inboxes than EXPECTED_INBOXES."""
        try:
            if bool(namespace.Offline):
                return "Outlook is working offline: reconnect"
        except Exception:  # noqa: BLE001 - a property that is unavailable does not mean a problem
            pass
        count = len(all_inboxes(namespace))
        return "No mail account is connected in Outlook" if count < EXPECTED_INBOXES else ""

    def _account_issue(self, issue: str) -> None:
        if self.state.get("accountIssue", "") != issue:
            self.state["accountIssue"] = issue
            self.save()
        self.paint()

    def _set_outlook(self, value: str, error: str = "") -> None:
        if (self.state.get("outlook"), self.state.get("error")) != (value, error):
            self.state.update(outlook=value, error=error)
            self.save()
        self.paint()

    def _refresh_unread(self, namespace: Any) -> None:
        deleted = namespace.GetDefaultFolder(DELETED).EntryID
        for entry_id in list(self.unread):
            try:
                item = namespace.GetItemFromID(entry_id)
                keep = bool(item.UnRead) and item.Parent.EntryID != deleted
            except Exception:  # noqa: BLE001 - message deleted or moved out of store
                keep = False
            if not keep:
                self.unread.pop(entry_id, None)
        self.save()

    def _reassess_unread(self, namespace: Any) -> None:
        """If type rules change, reassess unread messages once, so the envelope doesn't stay on an old verdict."""
        if self.state.get("rules") == RULES_VERSION:
            return
        for entry_id, level in list(self.unread.items()):
            try:
                mail = read_item(namespace.GetItemFromID(entry_id))
            except Exception:  # noqa: BLE001 - message deleted or moved
                mail = None
            if mail and level not in ("danger", "suspect"):
                kind = assess_mail(mail, self.verdict)["verdict"]
                kind = "code" if kind == "clean" and mail.get("otp") else kind
                self.unread[entry_id] = kind if kind not in ("danger", "suspect") else level
        self.state["rules"] = RULES_VERSION
        self.save()

    def _catch_up(self, namespace: Any, inboxes: list[Any]) -> None:
        """Every unchecked message of the last two days in each account's Inbox: what arrived while the engine or Outlook
        was closed, and what missed its event or synced late."""
        since = _local(datetime.fromtimestamp(time.time() - LATE_WINDOW))
        mails = []
        for inbox in inboxes:
            items = inbox.Items
            items.Sort("[ReceivedTime]", True)
            for index, item in enumerate(items):
                if index >= CATCH_UP_LIMIT or _local(item.ReceivedTime) <= since:
                    break
                if str(item.EntryID) not in self.seen:
                    mails.append(read_item(item))
        mails.sort(key=lambda m: str((m or {}).get("at") or ""), reverse=True)
        self.handle(list(reversed(mails)), lambda entry_id: remove_item(namespace, entry_id), self._inliner(namespace),
                    self._scanner(namespace), lambda entry_id: junk_item(namespace, entry_id), self._linker(namespace))

    def _scanner(self, namespace: Any) -> Callable[[str], dict[str, Any]]:
        return lambda entry_id: mail_threats.scan_attachments(namespace.GetItemFromID(entry_id), self.scanner)

    def _linker(self, namespace: Any) -> Callable[[str], int] | None:
        if self.links is None:
            return None
        return lambda entry_id: self.links.embed(namespace.GetItemFromID(entry_id))

    def _inliner(self, namespace: Any) -> Callable[[str], int]:
        return lambda entry_id: mail_inline.embed(namespace.GetItemFromID(entry_id), self.blocked)

    def click_targets(self) -> list[str]:
        """What an envelope click opens: when green, the oldest unread clean message alone, and after it is read and closed
        the green stays for the next; when grey or white nothing of the adverts opens, only the mail window as it is.
        Code messages come first, newest before oldest."""
        codes = [entry_id for entry_id, level in self.unread.items() if level == "code"]
        return list(reversed(codes)) + [entry_id for entry_id, level in self.unread.items() if level == "clean"]

    def _show_explorer(self, app: Any, inbox: Any) -> None:
        """Shows Outlook on the Inbox as if opened from its icon next to the clock.

        Outlook minimized to the system tray has a hidden window, refusing state changes before showing, causing
        the click to fail with 'has not yet been made visible' and opening nothing."""
        explorer = app.ActiveExplorer()
        if explorer is None:
            inbox.Display()
            explorer = app.ActiveExplorer()
        else:
            explorer.CurrentFolder = inbox
            explorer.Display()
        if explorer is not None:
            try:
                if explorer.WindowState == 1:  # olMinimized
                    explorer.WindowState = 2
                explorer.Activate()
            except Exception as error:  # noqa: BLE001 - window visible even if not focused
                logging.debug("mail open: %s", error)

    def log_click(self, opened: dict[str, Any] | None, previous_unread: bool | None) -> dict[str, Any]:
        """One line per click. Subject and sender only as verdict log, no message body."""
        last = self._last_click
        row: dict[str, Any] = {"at": _now_iso(), "opened": "message" if opened else "inbox",
                               "cleanLeft": sum(v == "clean" for v in self.unread.values())}
        if opened:
            row.update(subject=opened["subject"][:160], sender=opened["sender"])
            row["sameAsLast"] = opened["id"] == last.get("id")
            row["seriesWithLast"] = not row["sameAsLast"] and (opened["sender"], _template(opened["subject"])) == (
                last.get("sender"), _template(last.get("subject", "")))
        if previous_unread is not None:
            row["lastStillUnread"] = previous_unread
        self._last_click = dict(opened) if opened else {}
        with self.lock, self.clicks_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        return row

    def _open_inbox(self, app: Any, inbox: Any, namespace: Any) -> None:
        previous = None
        if self._last_click.get("id"):
            try:
                previous = bool(namespace.GetItemFromID(self._last_click["id"]).UnRead)
            except Exception:  # noqa: BLE001 - previous deleted or moved
                previous = None
        for entry_id in self.click_targets():
            try:
                item = namespace.GetItemFromID(entry_id)
                item.Display()
            except Exception:  # noqa: BLE001 - message deleted or moved: try the next one
                self.unread.pop(entry_id, None)
                continue
            # Opened by the user via click, so it's read: won't reappear as itself on the next click even if Outlook didn't mark it
            try:
                item.UnRead = False
                item.Save()
            except Exception as error:  # noqa: BLE001 - marking remains on Outlook
                logging.debug("mail mark read: %s", error)
            self.unread.pop(entry_id, None)
            self.save()
            self.log_click({"id": entry_id, "subject": str(item.Subject or ""), "sender": str(item.SenderEmailAddress or "")}, previous)
            return
        self._show_explorer(app, inbox)
        self.log_click(None, previous)

    def _attach(self, get_active: Callable[[], Any], dispatch: Callable[[], Any], pid_of: Callable[[], int],
                missing: type[BaseException] | tuple = Exception) -> Any:
        """The running Outlook or None. An Outlook that started hidden (with Windows, from its launcher) does not register in
        the COM table, so GetActiveObject failed while it ran and the envelope disappeared. So if the same process is found
        on two tries in a row (ATTACH_EVERY apart) it is connected directly; the two tries avoid starting Outlook from here
        while it is closing. Without a process, dispatch is never called."""
        try:
            active = get_active()
        except missing:
            pid = pid_of()
            steady, self._outlook_pid = bool(pid) and pid == self._outlook_pid, pid
            return dispatch() if steady else None
        self._outlook_pid = 0
        return active

    def _serve(self) -> None:
        import pythoncom
        import win32com.client

        active = self._attach(lambda: win32com.client.GetActiveObject("Outlook.Application"),
                              lambda: win32com.client.Dispatch("Outlook.Application"), outlook_pid, pythoncom.com_error)
        if active is None:
            self._set_outlook("closed")
            self._wait(self._attach_wait())
            return
        self._outlook_pid = 0
        app = win32com.client.DispatchWithEvents(active, _AppEvents)
        app.watch = self
        namespace = app.GetNamespace("MAPI")
        inbox = namespace.GetDefaultFolder(INBOX)
        # The Inbox of every account in Outlook, not only the default one
        inboxes = all_inboxes(namespace) or [inbox]
        inbox_items = [box.Items for box in inboxes]
        inbox_events = [win32com.client.WithEvents(items, _InboxEvents) for items in inbox_items]
        for events in inbox_events:
            events.watch = self
        self.quit, self.dirty = False, True
        self.pending.clear()
        process = outlook_handle()
        self._set_outlook("running")
        self._account_issue(self._stores_issue(namespace))
        self._catch_up(namespace, inboxes)
        self._reassess_unread(namespace)
        remove =lambda entry_id: remove_item(namespace, entry_id)  # noqa: E731
        last_refresh = 0.0
        last_sweep = time.monotonic()
        try:
            while not self.stop_event.is_set() and not self.quit:
                if self.sweep or time.monotonic() - last_sweep >= SWEEP_EVERY:
                    self.sweep, last_sweep = False, time.monotonic()
                    self._catch_up(namespace, inboxes)
                while self.pending:
                    entry_id = self.pending.popleft()
                    if entry_id not in self.seen:
                        self.handle([read_item(namespace.GetItemFromID(entry_id))], remove, self._inliner(namespace),
                                    self._scanner(namespace), lambda item_id: junk_item(namespace, item_id),
                                    self._linker(namespace))
                if self.dirty or (self.unread and time.monotonic() - last_refresh >= UNREAD_EVERY):
                    self.dirty, last_refresh = False, time.monotonic()
                    self._refresh_unread(namespace)
                if self.hold_read:
                    self.keep_read(namespace)
                if self.copy:
                    self.copy = False
                    try:
                        if not self.copy_code(namespace):
                            self._open_inbox(app, inbox, namespace)
                    except Exception as error:  # noqa: BLE001 - a failed copy does not stop mail checking
                        logging.warning("mail copy: %s", error)
                if self.sync:
                    self.sync = False
                    try:
                        self.send_receive(namespace)
                    except Exception as error:  # noqa: BLE001 - a failed update does not stop mail checking
                        logging.warning("mail sync: %s", error)
                    continue  # the sweep runs in the next cycle at once
                if self.show:
                    self.show = False
                    try:
                        self._open_inbox(app, inbox, namespace)
                    except Exception as error:  # noqa: BLE001 - open failure does not stop mail scanning
                        logging.warning("mail open: %s", error)
                self.paint()
                self._wait(UNREAD_EVERY if self.unread or self.hold_read else IDLE_WAIT, process)
        finally:
            try:
                for events in inbox_events:
                    events.close()
                app.close()
            except Exception as error:  # noqa: BLE001 - Outlook was ended by force: no connection to close
                logging.debug("mail watch close: %s", error)
            if process is not None:
                process.Close()
            del inbox_events, inbox_items, inboxes, inbox, namespace, app, active
        self._set_outlook("closed")

    def _run(self) -> None:
        import pythoncom
        import win32event

        pythoncom.CoInitialize()
        self._wake = win32event.CreateEvent(None, False, False, None)
        try:
            while not self.stop_event.is_set():
                try:
                    self._serve()
                except Exception as error:  # noqa: BLE001 - mail does not crash the engine
                    logging.warning("mail watch: %s", error)
                    self._set_outlook("error", str(error)[:300])
                    self._wait(ATTACH_EVERY)
        finally:
            pythoncom.CoUninitialize()

    def start(self) -> None:
        mail_threats.start_updates(self.stop_event)
        threading.Thread(target=self._run, name="mail-watch", daemon=True).start()

    def view(self) -> dict[str, Any]:
        with self.lock:
            recent = list(self.recent)
        day = time.time() - 86400
        fresh = [m for m in recent if _epoch(m.get("at", "")) >= day]
        level, tip = self.badge_state()
        return {**self.state, "badge": level, "badgeTip": tip, "unread": len(self.unread),
                "codes": sum(v == "code" for v in self.unread.values()),
                "removed": [m for m in recent if m["verdict"] == "danger"][:30], "recent": recent[:30],
                "suspect": [m for m in recent if m["verdict"] == "suspect"][:30],
                "today": {"danger": sum(m["verdict"] == "danger" for m in fresh), "suspect": sum(m["verdict"] == "suspect" for m in fresh),
                          "promo": sum(m["verdict"] in ("promo", "trackers") for m in fresh),
                          "clean": sum(m["verdict"] == "clean" for m in fresh)}}

    def shutdown(self) -> None:
        self.stop_event.set()
        self._signal()
