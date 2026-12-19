"""Mail images show in Outlook at their intended size, and blocking stays."""

import io
import unittest
from unittest import mock

import mail_inline


def png(width, height):
    from PIL import Image

    out = io.BytesIO()
    Image.new("RGB", (width, height)).save(out, "WEBP")
    return out.getvalue()


class ImageUrlsTests(unittest.TestCase):
    def test_skips_pixels_and_tracker_hosts(self):
        html = ('<img src="https://cdn.example/a.png" width="100">'
                '<img src="https://cdn.example/p.gif" width="1" height="1">'
                '<img src="https://track.example/x.png">'
                '<img style="display:none" src="https://cdn.example/h.png">'
                '<img src="https://cdn.example/a.png">')
        self.assertEqual(mail_inline.image_urls(html), ["https://cdn.example/a.png"])


class BoxTests(unittest.TestCase):
    def test_height_with_auto_width_keeps_ratio(self):
        tag = '<img height="50" src="x" style="padding:0 8px;height:50px;max-height:50px;width:auto;">'
        self.assertEqual(mail_inline.box(tag, (645, 192)), (168, 50))

    def test_css_size_wins_over_natural(self):
        self.assertEqual(mail_inline.box('<img src="x" style="width:100px;height:100px">', (800, 800)), (100, 100))

    def test_auto_after_explicit_height_keeps_it(self):
        tag = '<img height="auto" src="x" style="max-height: 40px; height:40px; width:auto; height: auto;" height="40">'
        self.assertEqual(mail_inline.box(tag, (360, 86)), (167, 40))

    def test_max_width_caps_natural(self):
        self.assertEqual(mail_inline.box('<img src="x" style="max-width:300px">', (600, 200)), (300, 100))

    def test_sized_replaces_old_attributes(self):
        got = mail_inline.sized('<img height="auto" src="cid:a" width="100%">', (10, 20))
        self.assertEqual(got, '<img width="10" height="20" src="cid:a">')


class RewriteTests(unittest.TestCase):
    def test_only_image_tags_change(self):
        url = "https://cdn.example/a.png"
        html = f'<a href="{url}"><img src="{url}" style="width:20px;height:10px"></a>'
        got = mail_inline.rewrite(html, {url: ("c1", (40, 20))})
        self.assertEqual(got, f'<a href="{url}"><img width="20" height="10" src="cid:c1" style="width:20px;height:10px"></a>')


class UnrenderableTests(unittest.TestCase):
    def test_webp_converted_png_left(self):
        answers = {"https://a.example/1.png": ("image/webp", png(4, 2)), "https://a.example/2.png": ("image/png", b"x")}
        with mock.patch.object(mail_inline, "fetch", side_effect=lambda url, blocked: answers[url]):
            got = mail_inline.unrenderable(list(answers), lambda host: False)
        self.assertEqual(list(got), ["https://a.example/1.png"])
        self.assertTrue(got["https://a.example/1.png"].startswith(b"\x89PNG"))

    def test_blocked_host_never_fetched(self):
        with mock.patch.object(mail_inline, "_open") as get:
            self.assertIsNone(mail_inline.fetch("https://ads.example/a.png", lambda host: host == "ads.example"))
        get.assert_not_called()

    def test_redirect_to_blocked_host_stops(self):
        hop = (302, {"Location": "https://ads.example/b.png"}, mock.Mock())
        with mock.patch.object(mail_inline, "_open", return_value=hop) as get:
            self.assertIsNone(mail_inline.fetch("https://cdn.example/a.png", lambda host: host == "ads.example"))
        self.assertEqual(get.call_count, 1)


if __name__ == "__main__":
    unittest.main()
