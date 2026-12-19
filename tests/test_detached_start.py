import unittest
from unittest import mock

import detached_start


class DetachedStartTests(unittest.TestCase):
    """The engine knows from its parent chain that it runs under an agent session, and is not fooled elsewhere."""

    TABLE = {
        10: (9, "pythonw.exe"), 9: (8, "pwsh.exe"), 8: (7, "cmd.exe"), 7: (6, "claude.exe"),
        6: (5, "Claude.exe"), 5: (1, "explorer.exe"),
        20: (21, "pythonw.exe"), 21: (5, "WmiPrvSE.exe"),
    }

    def walk(self, table: dict, pid: int, started) -> str:
        with mock.patch.object(detached_start, "_processes", return_value=table), \
                mock.patch.object(detached_start, "_started", side_effect=started):
            return detached_start.agent_ancestor(pid)

    def test_agent_found_up_the_chain(self) -> None:
        self.assertEqual(self.walk(self.TABLE, 10, lambda pid: pid), "claude.exe")

    def test_wmi_child_is_not_under_agent(self) -> None:
        self.assertEqual(self.walk(self.TABLE, 20, lambda pid: pid), "")

    def test_reused_parent_pid_is_not_an_ancestor(self) -> None:
        """A dead parent's reused pid became a process under claude.exe that started later: it is not the parent."""
        table = {30: (31, "pythonw.exe"), 31: (32, "wininit.exe"), 32: (33, "pwsh.exe"), 33: (34, "claude.exe"), 34: (1, "explorer.exe")}
        started = {30: 50, 31: 2, 32: 40, 33: 39, 34: 38}
        self.assertEqual(self.walk(table, 30, started.get), "")

    def test_unreadable_start_time_ends_the_walk(self) -> None:
        self.assertEqual(self.walk(self.TABLE, 10, lambda pid: 0), "")


if __name__ == "__main__":
    unittest.main()
