import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from jejaklog.__main__ import load, report
from jejaklog.parsers import Event, parse_access, parse_ssh, parse_windows
from jejaklog.rules import detect

SAMPLES = Path(__file__).parent.parent / "samples"
T = datetime(2026, 1, 1, tzinfo=timezone.utc)


def fails(n, gap, ip="203.0.113.1", user="root"):
    return [Event(T + timedelta(seconds=i * gap), "auth_fail", ip, user, line=i + 1) for i in range(n)]


def found(kind, name):
    events, _, _ = load(kind, SAMPLES / name, 2026)
    return {(a.rule, a.subject) for a in detect(events)}


class Samples(unittest.TestCase):
    def test_ssh(self):
        self.assertEqual(found("ssh", "auth.log"), {
            ("success_after_failures", "203.0.113.5"), ("brute_force", "203.0.113.5"),
            ("brute_force", "198.51.100.7"), ("password_spray", "198.51.100.7")})

    def test_web(self):
        self.assertEqual(found("web", "access.log"), {
            ("sql_injection", "203.0.113.9"), ("path_traversal", "203.0.113.9"),
            ("xss", "198.51.100.20"), ("web_scan", "198.51.100.99")})

    def test_windows(self):
        self.assertEqual(found("windows", "windows.jsonl"), {
            ("new_local_admin", "support_tmp"), ("audit_log_cleared", "support_tmp")})


class Edges(unittest.TestCase):
    def test_threshold(self):
        self.assertEqual(detect(fails(4, 1)), [])
        self.assertEqual([a.rule for a in detect(fails(5, 1))], ["brute_force"])

    def test_slow_attempts_are_missed(self):
        """Known limitation, kept as a test so it stays documented."""
        self.assertEqual(detect(fails(20, 600)), [])

    def test_username_cannot_spoof_source(self):
        line = "Jan  1 00:00:00 h sshd[1]: Failed password for invalid user a from 10.0.0.1 port 1 from 203.0.113.2 port 22 ssh2"
        self.assertEqual(parse_ssh(line, 1, 2026)[0].source, "203.0.113.2")

    def test_repeated_message(self):
        line = "Jan  1 00:00:00 h sshd[1]: message repeated 5 times: [ Failed password for root from 203.0.113.2 port 22 ssh2]"
        self.assertEqual(len(parse_ssh(line, 1, 2026)), 5)

    def test_garbage(self):
        for parser in (parse_ssh, parse_access, parse_windows):
            for line in ("", "hello", "[]", "{}", "null"):
                self.assertEqual(parser(line, 1, 2026), [])

    def test_union_selection_is_not_sql_injection(self):
        line = '192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "GET /s?q=student+union+selection HTTP/1.1" 200 1'
        self.assertEqual(detect(parse_access(line, 1, 2026)), [])

    def test_username_in_advice_is_neutralised(self):
        events = fails(5, 1) + [Event(T + timedelta(seconds=30), "auth_ok", "203.0.113.1", "<b>[x](y)", line=9)]
        self.assertNotIn("<b>", report(detect(events), "x", 6, 6))

    def test_report_neutralises_markup(self):
        events = [Event(T, "log_cleared", user="<img src=x>|`", line=1)]
        text = report(detect(events), "x", 1, 1)
        self.assertNotIn("<img", text)


if __name__ == "__main__":
    unittest.main()
