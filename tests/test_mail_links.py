"""The user's click on a link in a message is their decision: blocking does not stop it."""

import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import mail_links
from mail_links import LinkGate, unwrap

DEVPOST = ("https://e.customeriomail.com/e/c/eyJlbWFpbF9pZCI6ImRnUUlBUUQtd1lJRl9zR0NCUUdpaFdJOGx4bEVZMkdYdWhzWEgtTT0iLCJo"
           "cmVmIjoiaHR0cHM6Ly9mb3Jtcy5nbGUvcEFXZVJhNmJiTm1MZGVFTTkiLCJpbnRlcm5hbCI6IjA4ZGUwMmRlZDIwMWZlYzE4MjA1In0/"
           "c12798a52393d523a94a43e6064367f6cd631a82c7ef4a360fb3caf49916648b")
BLOCKED = {"e.customeriomail.com", "click.tracker.example", "ads.locked.example"}


def gate(tmp, threat=lambda url: False):
    return LinkGate(Path(tmp), lambda host: host in BLOCKED, threat, lambda host: host == "ads.locked.example")


class UnwrapTests(unittest.TestCase):
    def test_customerio_link_opens_its_form(self):
        self.assertEqual(unwrap(DEVPOST), "https://forms.gle/pAWeRa6bbNmLdeEM9")

    def test_query_target_is_unwrapped(self):
        self.assertEqual(unwrap("https://click.tracker.example/c?id=9&url=https%3A%2F%2Fexample.org%2Fa%3Fb%3D1"),
                         "https://example.org/a?b=1")

    def test_opaque_link_stays(self):
        url = "https://click.tracker.example/ls/click?upn=abc123"
        self.assertEqual(unwrap(url), url)


class RewriteTests(unittest.TestCase):
    def test_tracked_link_goes_straight_to_its_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            html, count = gate(tmp).rewrite(f'<p><a class="b" href="{DEVPOST}">Share feedback</a></p>')
        self.assertEqual(count, 1)
        self.assertIn('href="https://forms.gle/pAWeRa6bbNmLdeEM9"', html)
        self.assertNotIn("customeriomail", html)

    def test_outlook_vml_button_is_rewritten_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            html, count = gate(tmp).rewrite(f'<!--[if mso]><v:roundrect xmlns:v="urn:schemas-microsoft-com:vml" '
                                            f'href="{DEVPOST}" arcsize="10%"><![endif]-->')
        self.assertEqual(count, 1)
        self.assertIn('href="https://forms.gle/pAWeRa6bbNmLdeEM9"', html)

    def test_opaque_blocked_link_gets_a_signed_click_pass(self):
        url = "https://click.tracker.example/ls/click?upn=abc123"
        with tempfile.TemporaryDirectory() as tmp:
            links = gate(tmp)
            html, count = links.rewrite(f"<a href='{url}'>x</a>")
            self.assertEqual(count, 1)
            go = html.split("href='", 1)[1].split("'", 1)[0].replace("&amp;", "&")
            self.assertTrue(go.startswith(mail_links.GO_PREFIX))
            query = parse_qs(urlsplit(go).query)
            self.assertFalse(links.passing("click.tracker.example"))
            self.assertEqual(links.open(query["u"][0], query["s"][0]), url)
            self.assertTrue(links.passing("click.tracker.example"))
            self.assertFalse(links.passing("other.example"))
            self.assertIn("user-click", (Path(tmp) / "click-passes.ndjson").read_text(encoding="utf-8"))

    def test_forged_pass_opens_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            links = gate(tmp)
            self.assertIsNone(links.open("https://click.tracker.example/x", "0" * 32))
            self.assertFalse(links.passing("click.tracker.example"))

    def test_security_threat_and_locked_ad_stay_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            links = gate(tmp, threat=lambda url: "forms.gle" in url)
            self.assertEqual(links.rewrite(f'<a href="{DEVPOST}">x</a>')[1], 0)
            self.assertEqual(links.rewrite('<a href="https://ads.locked.example/c?id=1">x</a>')[1], 0)
            self.assertIsNone(links.open("https://ads.locked.example/c?id=1", links._sign("https://ads.locked.example/c?id=1")))

    def test_unblocked_links_are_left_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            html = '<a href="https://example.org/?url=https://other.example">x</a> <a href="mailto:a@b.c">m</a>'
            self.assertEqual(gate(tmp).rewrite(html), (html, 0))

    def test_signing_key_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = gate(tmp).go_url("https://click.tracker.example/x")
            self.assertEqual(gate(tmp).go_url("https://click.tracker.example/x"), first)


class DnsPassTests(unittest.TestCase):
    def test_click_pass_lets_the_blocked_host_resolve(self):
        import dns_engine

        class Policy:
            def action_for(self, domain):
                return "block"

        resolver = dns_engine.Resolver.__new__(dns_engine.Resolver)
        resolver.self_test_lock = __import__("threading").Lock()
        resolver.self_test_actions = {}
        resolver.pc_policy = Policy()
        resolver._is_pc = lambda ip: True
        self.assertEqual(resolver._action_for("e.customeriomail.com", "127.0.0.1"), "block")
        resolver.link_pass = lambda domain: domain == "e.customeriomail.com"
        self.assertEqual(resolver._action_for("e.customeriomail.com", "127.0.0.1"), "monitor")
        self.assertEqual(resolver._action_for("other.example", "127.0.0.1"), "block")


if __name__ == "__main__":
    unittest.main()
