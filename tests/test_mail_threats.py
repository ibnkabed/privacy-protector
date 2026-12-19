"""Mail fraud and virus detector."""

import json
import tempfile
import unittest
import zipfile
from datetime import datetime
from pathlib import Path
from unittest import mock

import mail_threats
from mail_watch import MailWatch, assess_mail


def verdict(domain):
    return "green"


def mail(**fields):
    return {"id": "m1", "at": datetime.now().astimezone().isoformat(), "subject": "Hello", "sender": "friend@good.example",
            "senderName": "Friend", "links": [], "urls": [], "anchors": [], "auth": {"dmarc": "pass"}, "attachments": [], **fields}


LISTS = ({"evil-login.example": {"phishing-filter"}, "army-only.example": {"phishing-army"},
          "notifications.googleapis.com": {"phishing-army", "phishing-filter"}},
         {"pages.example-host.com/phish/page": {"openphish"}})


class ListTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(mail_threats, "_load", return_value=LISTS)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_curated_list_hit_is_danger(self):
        got = assess_mail(mail(urls=["https://www.evil-login.example/x"]), verdict)
        self.assertEqual(got["verdict"], "danger")
        self.assertIn("evil-login.example", " ".join(got["reasons"]))

    def test_subdomain_of_listed_domain_is_caught(self):
        self.assertEqual(assess_mail(mail(urls=["http://a.b.evil-login.example/"]), verdict)["verdict"], "danger")

    def test_single_uncurated_list_is_only_suspect(self):
        self.assertEqual(assess_mail(mail(urls=["http://army-only.example/"]), verdict)["verdict"], "suspect")

    def test_big_company_host_is_never_condemned_by_a_list(self):
        # Measured: phishing-army flagged Google's notification host in 11 real messages
        got = assess_mail(mail(sender="x@google.com", urls=["https://notifications.googleapis.com/email/t"]), verdict)
        self.assertNotIn(got["verdict"], ("danger", "suspect"))

    def test_url_feed_matches_page_on_shared_host(self):
        got = assess_mail(mail(urls=["https://pages.example-host.com/phish/page?id=1"]), verdict)
        self.assertEqual(got["verdict"], "danger")

    def test_sender_domain_in_list_is_danger(self):
        self.assertEqual(assess_mail(mail(sender="x@evil-login.example"), verdict)["verdict"], "danger")


class SignalTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(mail_threats, "_load", return_value=({}, {}))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_lookalike_domains(self):
        for host, brand in (("paypa1.com", "paypal"), ("rnicrosoft.com", "microsoft"), ("paypal-secure-login.com", "paypal"),
                            ("netfllx.com", "netflix")):
            self.assertEqual(mail_threats.lookalike(host), brand, host)
        for host in ("google.com", "accounts.google.com", "amazon.sa", "microsoftonline.com", "finance.yahoo.com", "alinma.com"):
            self.assertEqual(mail_threats.lookalike(host), "", host)

    def test_lookalike_link_is_suspect(self):
        self.assertEqual(assess_mail(mail(urls=["https://paypa1.com/login"]), verdict)["verdict"], "suspect")

    def test_spoofed_brand_with_failed_authentication_is_danger(self):
        got = assess_mail(mail(sender="alert@random-host.example", senderName="PayPal Security", auth={"dmarc": "fail"}), verdict)
        self.assertEqual(got["verdict"], "danger")

    def test_brand_name_alone_is_not_enough(self):
        got = assess_mail(mail(sender="news@appleinsider.example", senderName="Apple Insider"), verdict)
        self.assertNotIn(got["verdict"], ("danger", "suspect"))

    def test_real_brand_domain_is_fine(self):
        got = assess_mail(mail(sender="service@intl.paypal.com", senderName="PayPal"), verdict)
        self.assertNotIn(got["verdict"], ("danger", "suspect"))

    def test_at_sign_trick_is_suspect(self):
        got = assess_mail(mail(urls=["http://paypal.com@evil.example/login"]), verdict)
        self.assertEqual(got["verdict"], "suspect")
        self.assertIn("evil.example", " ".join(got["reasons"]))

    def test_shown_text_differs_from_target(self):
        html = '<a href="https://evil.example/x">www.alinma.com</a> <a href="https://click.mailer.example/y">example.com</a>'
        pairs = mail_threats.anchors(html)
        self.assertEqual(mail_threats._mismatch(*pairs[0]), "alinma.com")
        self.assertEqual(mail_threats._mismatch(*pairs[1]), "")  # A sending service's tracking link is not fraud
        got = assess_mail(mail(anchors=pairs, sender="x@other.example", senderName="Alinma Bank"), verdict)
        self.assertEqual(got["verdict"], "suspect")

    def test_html_attachment_is_suspect_and_svg_alone_is_not(self):
        self.assertEqual(assess_mail(mail(attachments=["invoice.html"]), verdict)["verdict"], "suspect")
        self.assertNotIn(assess_mail(mail(attachments=["logo.svg"]), verdict)["verdict"], ("danger", "suspect"))

    def test_defender_threat_in_attachment_is_danger(self):
        got = assess_mail(mail(attachments=["report.pdf"], scan={"threats": ["report.pdf"], "scanned": 1}), verdict)
        self.assertEqual(got["verdict"], "danger")

    def test_authentication_header_is_parsed(self):
        headers = ("Received: x\r\nAuthentication-Results: mx.google.com;\r\n       dkim=pass header.i=@x.example;\r\n"
                   "       spf=softfail smtp.mailfrom=x.example;\r\n       dmarc=fail (p=NONE) header.from=x.example\r\n"
                   "Reply-To: Thief <thief@else.example>\r\n")
        self.assertEqual(mail_threats.auth_results(headers), {"dkim": "pass", "spf": "softfail", "dmarc": "fail"})
        self.assertEqual(mail_threats.reply_to_domain(headers), "else.example")

    def test_links_and_text_are_never_kept(self):
        got = assess_mail(mail(urls=["https://paypa1.com/secret-token-123"], anchors=[("https://x.example", "secret words")]), verdict)
        text = json.dumps(got, ensure_ascii=False)
        self.assertNotIn("secret", text)
        self.assertNotIn("/secret-token", text)


class AttachmentTests(unittest.TestCase):
    def test_saves_scans_and_deletes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            zipped = root / "src.zip"
            with zipfile.ZipFile(zipped, "w") as archive:
                archive.writestr("inner/setup.exe", b"MZ")

            class Attachment:
                def __init__(self, name, data):
                    self.FileName, self.Size, self.data = name, len(data), data

                def SaveAsFile(self, path):  # noqa: N802
                    Path(path).write_bytes(self.data)

            item = type("Item", (), {"Attachments": [Attachment("a.pdf", b"%PDF"), Attachment("photo.jpg", b"x"),
                                                      Attachment("files.zip", zipped.read_bytes())]})()
            seen = []
            found = mail_threats.scan_attachments(item, lambda path: seen.append(path.name) or {"verdict": "threat" if path.name.endswith("a.pdf") else "clean"},
                                                  root / "scan")
            self.assertEqual(found["threats"], ["a.pdf"])
            self.assertEqual(found["runnableInside"], ["setup.exe"])
            self.assertEqual(len(seen), 2)  # The image is not scanned
            self.assertEqual(list((root / "scan").iterdir()), [])  # The temporary folder was removed


class HandleTests(unittest.TestCase):
    def test_suspect_goes_to_junk_and_never_lights_the_envelope(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(mail_threats, "_load", return_value=({}, {})):
            watch = MailWatch(Path(folder), verdict)
            junked, removed = [], []
            found = watch.handle([mail(urls=["https://paypa1.com/login"])], removed.append, junk=junked.append)
            self.assertEqual(found[0]["verdict"], "suspect")
            self.assertEqual(junked, ["m1"])
            self.assertEqual(removed, [])
            self.assertEqual(watch.unread, {})
            self.assertEqual(watch.view()["today"]["suspect"], 1)


class ListUpdateTests(unittest.TestCase):
    def test_bad_download_keeps_last_list(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(mail_threats, "LISTS_DIR", Path(folder)), \
                mock.patch.object(mail_threats, "META_PATH", Path(folder) / "meta.json"):
            good = "\n".join(f"bad{i}.example" for i in range(3000))
            self.assertEqual(mail_threats.update(["phishing-filter"], lambda url: good), {"phishing-filter": "updated"})
            self.assertEqual(mail_threats.update(["phishing-filter"], lambda url: "tiny.example"), {"phishing-filter": "rejected"})
            self.assertEqual(len((Path(folder) / "phishing-filter.txt").read_text().split()), 3000)


if __name__ == "__main__":
    unittest.main()
