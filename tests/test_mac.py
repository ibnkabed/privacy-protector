"""Privacy Protector for Mac: what differs on macOS (run by .github/workflows/mac.yml on a macOS runner)."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import paths  # noqa: E402
import settings  # noqa: E402
from features import Features  # noqa: E402


@unittest.skipUnless(sys.platform == "darwin", "macOS only")
class MacTests(unittest.TestCase):
    def test_data_lives_in_application_support(self):
        self.assertEqual(paths._data_root(),
                         Path.home() / "Library" / "Application Support" / "Privacy Protector" / "data")

    def test_windows_only_switches_stay_off(self):
        data = settings.normalize({"phone": True, "pc": True, "outlook": True, "defender": True,
                                   "tempCleanup": True, "capabilities": {"enabled": True}, "trackerLists": True})
        self.assertTrue(data["phone"] and data["trackerLists"])
        self.assertFalse(data["pc"] or data["outlook"] or data["defender"] or data["tempCleanup"])
        self.assertFalse(data["capabilities"]["enabled"])

    def test_phone_protection_listens_on_the_network_without_any_script(self):
        with tempfile.TemporaryDirectory() as folder:
            user = settings.Settings(Path(folder) / "settings.json")
            bound: list = []
            features = Features(user, dns=bound.append, switches={})
            user.update({"phone": True, "pc": True})
            self.assertEqual(bound[-1], "0.0.0.0")
            self.assertEqual(features.last_error, "")
            user.update({"phone": False})
            self.assertIsNone(bound[-1])


if __name__ == "__main__":
    unittest.main()
