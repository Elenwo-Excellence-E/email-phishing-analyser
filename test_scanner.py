#!/usr/bin/env python3
"""Tests for mailbox_scanner.py using a fake IMAP server (no network, no real mailbox).

Usage:  py test_scanner.py
"""
import json
import re
import tempfile
import unittest
from pathlib import Path

import email_detector_v2 as detector
import mailbox_scanner as scanner
import run_tests

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"


class FakeIMAP:
    """Behaves like imaplib.IMAP4_SSL for the few commands the scanner uses."""

    def __init__(self, messages, uidvalidity=7):
        self.messages = dict(messages)
        self.uidvalidity = uidvalidity
        self.log = []
        self.readonly = None

    def select(self, mailbox, readonly=False):
        self.log.append(("SELECT", mailbox, readonly))
        self.readonly = readonly
        return "OK", [str(len(self.messages)).encode()]

    def response(self, code):
        return code, [str(self.uidvalidity).encode()]

    def uid(self, command, *args):
        command = command.upper()
        self.log.append((command, args))
        if command == "SEARCH":
            criteria, uids = args[-1], sorted(self.messages)
            if criteria == "ALL":
                result = uids
            else:
                start = int(re.match(r"UID (\d+):\*", criteria).group(1))
                # Real IMAP quirk: "n:*" always includes the newest message.
                result = [u for u in uids if u >= start] or uids[-1:]
            return "OK", [b" ".join(str(u).encode() for u in result)]
        if command == "FETCH":
            uid, item = int(args[0]), args[1]
            raw = self.messages[uid]
            if "RFC822.SIZE" in item:
                return "OK", [("%d (UID %d RFC822.SIZE %d)" % (uid, uid, len(raw))).encode()]
            header = ("%d (UID %d BODY[] {%d}" % (uid, uid, len(raw))).encode()
            return "OK", [(header, raw), b")"]
        raise AssertionError("scanner sent an unexpected command: " + command)


def sample(name):
    return (SAMPLES / name).read_bytes()


class ScannerTests(unittest.TestCase):
    def setUp(self):
        run_tests.use_kestrel_config()
        self.mailbox = {101: sample("email1.eml"), 102: sample("email15.eml"),
                        103: sample("email11.eml"), 104: sample("email17.eml"),
                        105: sample("email13.eml")}

    def scan(self, fake, saved=None, **kwargs):
        return scanner.scan_folder(scanner.ReadOnlyIMAP(fake), "INBOX", saved, **kwargs)

    def test_first_run_scans_only_newest_messages(self):
        records, state = self.scan(FakeIMAP(self.mailbox), limit=3)
        self.assertEqual([r["uid"] for r in records], [103, 104, 105])
        self.assertEqual(state["last_uid"], 105)

    def test_verdicts_are_correct(self):
        records, _ = self.scan(FakeIMAP(self.mailbox))
        verdict = {r["uid"]: r["verdict"] for r in records}
        self.assertEqual(verdict[101], "HIGH RISK")      # spoofed CEO fraud
        self.assertEqual(verdict[103], "HIGH RISK")      # compromised internal mailbox
        self.assertEqual(verdict[105], "HIGH RISK")      # hidden-character bank change
        self.assertIn(verdict[102], ("NO INDICATORS", "LOW RISK"))   # genuine invoice
        self.assertEqual(verdict[104], "NO INDICATORS")  # approved third party

    def test_nothing_is_rescanned_despite_the_imap_star_quirk(self):
        fake = FakeIMAP(self.mailbox)
        _, state = self.scan(fake)
        records, state2 = self.scan(fake, state)
        self.assertEqual(records, [])
        self.assertEqual(state2["last_uid"], 105)

    def test_only_new_mail_is_scanned_next_time(self):
        fake = FakeIMAP(self.mailbox)
        _, state = self.scan(fake)
        fake.messages[106] = sample("email7.eml") if (SAMPLES / "email7.eml").exists() else sample("email07.eml")
        records, state2 = self.scan(fake, state)
        self.assertEqual([r["uid"] for r in records], [106])
        self.assertEqual(state2["last_uid"], 106)

    def test_limit_leaves_the_rest_for_the_next_run(self):
        fake = FakeIMAP(self.mailbox)
        _, state = self.scan(fake, limit=2)           # first run: newest 2 -> 104, 105
        fake.messages.update({106: sample("email1.eml"), 107: sample("email1.eml"),
                              108: sample("email1.eml")})
        records, state = self.scan(fake, state, limit=2)
        self.assertEqual([r["uid"] for r in records], [106, 107])
        records, state = self.scan(fake, state, limit=2)
        self.assertEqual([r["uid"] for r in records], [108])

    def test_server_renumbering_restarts_safely(self):
        fake = FakeIMAP(self.mailbox, uidvalidity=7)
        _, state = self.scan(fake)
        fake.uidvalidity = 8
        records, _ = self.scan(fake, state, limit=2)
        self.assertEqual([r["uid"] for r in records], [104, 105])

    def test_mailbox_is_never_modified(self):
        fake = FakeIMAP(self.mailbox)
        self.scan(fake)
        self.assertTrue(fake.readonly, "folder must be opened read-only")
        for entry in fake.log:
            if entry[0] in ("SEARCH", "FETCH"):
                if entry[0] == "FETCH":
                    self.assertIn(entry[1][1].upper(), ("(RFC822.SIZE)", "(BODY.PEEK[])"))
            else:
                self.assertEqual(entry[0], "SELECT")

    def test_guard_blocks_every_changing_command(self):
        guard = scanner.ReadOnlyIMAP(FakeIMAP(self.mailbox))
        for command, args in (("STORE", ("101", "+FLAGS", "\\Deleted")), ("COPY", ("101", "Trash")),
                              ("EXPUNGE", ()), ("MOVE", ("101", "Junk"))):
            with self.assertRaises(PermissionError):
                guard.uid(command, *args)
        with self.assertRaises(PermissionError):
            guard.uid("FETCH", "101", "(RFC822)")      # plain RFC822 would mark mail as read

    def test_oversized_message_is_skipped(self):
        records, _ = self.scan(FakeIMAP(self.mailbox), max_bytes=100)
        self.assertTrue(all(r.get("skipped") for r in records))

    def test_one_failing_message_does_not_stop_the_scan(self):
        original = detector.analyse_bytes
        calls = {"n": 0}

        def flaky(raw, source="x"):
            calls["n"] += 1
            if calls["n"] == 2:
                raise ValueError("boom")
            return original(raw, source)

        detector.analyse_bytes = flaky
        try:
            records, state = self.scan(FakeIMAP(self.mailbox))
        finally:
            detector.analyse_bytes = original
        self.assertEqual(len(records), 5)
        self.assertEqual(sum(1 for r in records if "error" in r), 1)
        self.assertEqual(state["last_uid"], 105)

    def test_results_never_contain_the_message_body(self):
        records, _ = self.scan(FakeIMAP(self.mailbox))
        text = json.dumps(records)
        self.assertNotIn("acquisition partner", text)     # a sentence from email1's body
        self.assertNotIn("Please call", text)

    def test_results_and_state_files_round_trip(self):
        records, state = self.scan(FakeIMAP(self.mailbox))
        with tempfile.TemporaryDirectory() as tmp:
            out, st = Path(tmp) / "r.jsonl", Path(tmp) / "state.json"
            scanner.append_results(out, records)
            scanner.append_results(out, records[:1])           # appending must not overwrite
            lines = out.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), len(records) + 1)
            self.assertTrue(all(json.loads(line)["uid"] for line in lines))
            scanner.save_state(st, {"k": state})
            self.assertEqual(scanner.load_state(st), {"k": state})
            st.write_text("{not json", encoding="utf-8")
            self.assertEqual(scanner.load_state(st), {})       # corrupt state: start fresh, no crash

    def test_folder_names_are_quoted(self):
        self.assertEqual(scanner.quote_folder("Suspicious Mail"), '"Suspicious Mail"')
        self.assertEqual(scanner.quote_folder('a"b'), '"a\\"b"')

    def test_watch_interval_has_a_floor(self):
        with self.assertRaises(SystemExit):
            scanner.parse_args(["--host", "h", "--user", "u", "--watch", "5"])


class LoaderTests(unittest.TestCase):
    class FakeWriter:
        def __init__(self):
            self.created, self.appended = [], []

        def create(self, name):
            self.created.append(name)
            return "OK", []

        def append(self, folder, flags, date, raw):
            self.appended.append((folder, raw))
            return "OK", []

    def test_only_numbered_samples_are_loaded_in_order(self):
        import load_samples
        names = [p.name for p in load_samples.sample_files(SAMPLES)]
        self.assertEqual(names[:3], ["email1.eml", "email2.eml", "email3.eml"])
        self.assertIn("email17.eml", names)
        self.assertNotIn("expected.csv", names)
        self.assertEqual(len(names), 17)

    def test_loader_refuses_inbox_and_uses_crlf(self):
        import load_samples
        fake = self.FakeWriter()
        with self.assertRaises(ValueError):
            load_samples.load(fake, "inbox", [])
        self.assertEqual(fake.appended, [])
        added = load_samples.load(fake, "PhishingTest", load_samples.sample_files(SAMPLES)[:2])
        self.assertEqual(added, 2)
        for _, raw in fake.appended:
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))   # no bare LF left

    def test_full_round_trip_loader_then_scanner(self):
        import load_samples
        fake = self.FakeWriter()
        files = load_samples.sample_files(SAMPLES)
        load_samples.load(fake, "PhishingTest", files)
        run_tests.use_kestrel_config()
        mailbox = {100 + i: raw for i, (_, raw) in enumerate(fake.appended, 1)}
        records, _ = scanner.scan_folder(scanner.ReadOnlyIMAP(FakeIMAP(mailbox)), "PhishingTest", None)
        self.assertEqual(len(records), 17)
        self.assertTrue(all("verdict" in r for r in records))


if __name__ == "__main__":
    unittest.main(verbosity=2)
