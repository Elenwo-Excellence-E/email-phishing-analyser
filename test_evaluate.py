#!/usr/bin/env python3
"""Tests for evaluate.py using small corpora built from the sample emails.

Usage:  py test_evaluate.py
"""
import csv
import tempfile
import unittest
from pathlib import Path

import email_detector_v2 as detector
import evaluate
import run_tests

HERE = Path(__file__).resolve().parent
SAMPLES = HERE / "samples"
ENVELOPE = b"From sender@example.test Mon Jan  1 00:00:00 2026\n"


def sample(name):
    return (SAMPLES / name).read_bytes()


def as_mbox(*raws):
    """Join messages into one mbox file."""
    return b"".join(ENVELOPE + raw.replace(b"\r\n", b"\n").rstrip(b"\n") + b"\n\n" for raw in raws)


class EvaluateTests(unittest.TestCase):
    def setUp(self):
        run_tests.use_kestrel_config()
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        # legitimate: four samples as extension-less files (SpamAssassin / Enron style) + noise files
        self.legit = root / "legit"
        (self.legit / "sub").mkdir(parents=True)
        for i, name in enumerate(["email14.eml", "email15.eml", "email16.eml", "email17.eml"]):
            target = self.legit / ("sub" if i % 2 else ".") / ("%05d.abc" % i if False else "%05d" % i)
            target.write_bytes(sample(name))
        (self.legit / "cmds").write_text("rm -rf nothing\n")              # SpamAssassin ships a 'cmds' file
        (self.legit / "notes.txt").write_text("this is not an email at all\n")
        # phishing: thirteen samples inside ONE mbox file
        self.phish = root / "phish"
        self.phish.mkdir()
        names = ["email1.eml", "email2.eml", "email3.eml", "email4.eml", "email5.eml"] + \
                ["email%02d.eml" % n for n in range(6, 14)]
        (self.phish / "phishing-2026").write_bytes(as_mbox(*[sample(n) for n in names]))
        self.out = root / "out"

    def tearDown(self):
        self.tmp.cleanup()

    def args(self, *extra):
        return evaluate.parse_args(["--legit", str(self.legit), "--phish", str(self.phish),
                                    "--out-dir", str(self.out), *extra])

    def test_wilson_interval_matches_known_values(self):
        lo, hi = evaluate.wilson(0, 10)
        self.assertAlmostEqual(lo, 0.0, places=4)
        self.assertAlmostEqual(hi, 0.2775, places=3)
        lo, hi = evaluate.wilson(10, 10)
        self.assertAlmostEqual(lo, 0.7225, places=3)
        self.assertAlmostEqual(hi, 1.0, places=4)
        lo, hi = evaluate.wilson(50, 100)
        self.assertAlmostEqual(lo, 0.4038, places=3)
        self.assertAlmostEqual(hi, 0.5962, places=3)
        self.assertEqual(evaluate.wilson(0, 0), (0.0, 0.0))

    def test_single_envelope_file_is_one_message_but_mbox_is_many(self):
        single = self.legit / "single"
        single.write_bytes(ENVELOPE + sample("email15.eml"))
        self.assertFalse(evaluate.looks_like_mbox(single))
        self.assertTrue(evaluate.looks_like_mbox(self.phish / "phishing-2026"))

    def test_corpus_counts_messages_and_skips_noise(self):
        legit = evaluate.Corpus([self.legit])
        phish = evaluate.Corpus([self.phish])
        try:
            self.assertEqual(len(legit.entries), 5)             # 4 emails + notes.txt (checked later)
            self.assertEqual(len(phish.entries), 13)            # 13 messages inside one mbox
            self.assertEqual(legit.skipped["not a mail file"], 1)   # 'cmds' is skipped at once
        finally:
            legit.close()
            phish.close()

    def test_non_email_text_file_is_skipped_not_scored(self):
        rows, skipped = evaluate.analyse_corpus("legit", evaluate.Corpus([self.legit]), 0,
                                                __import__("random").Random(1), False, False)
        self.assertEqual(len(rows), 4)
        self.assertEqual(skipped["not a mail file"], 2)         # cmds + notes.txt

    def test_with_the_sample_config_the_pipeline_is_perfect(self):
        _, legit, phish = evaluate.run(self.args("--config", str(HERE / "config.json")))
        self.assertEqual((len(legit), len(phish)), (4, 13))
        self.assertEqual(evaluate.flagged(legit, 2), 0)         # no false positives
        self.assertEqual(evaluate.flagged(phish, 2), 13)        # every phishing sample caught

    def test_without_a_config_organisation_checks_are_off(self):
        report, _, phish = evaluate.run(self.args())
        self.assertIn("no organisation config", report)
        self.assertEqual(detector.TRUSTED_ORG_DOMAINS, [])
        codes = {c for r in phish for c in r["codes"]}
        self.assertNotIn("TRUSTED_DOMAIN_SPOOF", codes)
        self.assertNotIn("LOOKALIKE_SENDER_DOMAIN", codes)

    def test_files_are_written_and_subjects_are_private_by_default(self):
        evaluate.run(self.args())
        report = (self.out / "evaluation_report.md").read_text(encoding="utf-8")
        self.assertIn("False-positive rate", report)
        with open(self.out / "evaluation_results.csv", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), 17)
        self.assertNotIn("subject", rows[0])
        self.assertNotIn("from", rows[0])
        evaluate.run(self.args("--include-subjects"))
        with open(self.out / "evaluation_results.csv", encoding="utf-8") as handle:
            first = next(csv.DictReader(handle))
        self.assertIn("subject", first)
        self.assertIn("from_name", first)

    def test_limit_and_seed_give_a_repeatable_sample(self):
        _, legit1, phish1 = evaluate.run(self.args("--limit", "3", "--seed", "5"))
        _, legit2, phish2 = evaluate.run(self.args("--limit", "3", "--seed", "5"))
        self.assertEqual((len(legit1), len(phish1)), (3, 3))     # never short, even with a junk file around
        _, legit3, _ = evaluate.run(self.args("--limit", "4", "--seed", "9"))
        self.assertEqual(len(legit3), 4)
        self.assertEqual([r["source"] for r in phish1], [r["source"] for r in phish2])

    def test_missing_or_empty_folders_give_a_clear_error(self):
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        args = evaluate.parse_args(["--legit", str(empty), "--phish", str(empty),
                                    "--out-dir", str(self.out)])
        with self.assertRaises(ValueError):
            evaluate.run(args)
        args = evaluate.parse_args(["--legit", str(self.tmp.name) + "/nope", "--phish", str(self.phish)])
        with self.assertRaises(FileNotFoundError):
            evaluate.run(args)

    def test_one_unreadable_file_does_not_stop_the_run(self):
        from unittest import mock
        (self.phish / "blocked.eml").write_bytes(sample("email1.eml"))
        real = evaluate.looks_like_mbox

        def flaky(path):
            if Path(path).name == "blocked.eml":
                raise OSError(22, "Invalid argument", str(path))     # what Windows reported
            return real(path)

        with mock.patch.object(evaluate, "looks_like_mbox", flaky):
            report, legit, phish = evaluate.run(self.args("--config", str(HERE / "config.json")))
        self.assertEqual((len(legit), len(phish)), (4, 13))            # everything else still analysed
        self.assertIn("1 unreadable file", report)
        self.assertIn("could not be opened", report)

    def test_a_file_that_fails_while_being_read_is_skipped_too(self):
        from unittest import mock
        (self.phish / "blocked2.eml").write_bytes(sample("email1.eml"))
        real = evaluate.Corpus.read

        def flaky(corpus, entry):
            if entry[0].name == "blocked2.eml":
                raise OSError(22, "Invalid argument", str(entry[0]))
            return real(corpus, entry)

        with mock.patch.object(evaluate.Corpus, "read", flaky):
            report, legit, phish = evaluate.run(self.args("--config", str(HERE / "config.json")))
        self.assertEqual(len(phish), 13)
        self.assertIn("1 unreadable file", report)

    def test_split_halves_are_complete_disjoint_stable_and_location_independent(self):
        entries = [(Path("folderA") / ("%05d.abc" % i), None) for i in range(2000)]
        halves = [evaluate.split_of(e) for e in entries]
        self.assertEqual(set(halves), {"dev", "test"})
        share = halves.count("dev") / len(halves)
        self.assertTrue(0.45 < share < 0.55, share)
        self.assertEqual(halves, [evaluate.split_of(e) for e in entries])          # repeatable
        moved = [(Path("elsewhere") / e[0].name, None) for e in entries]
        self.assertEqual(halves, [evaluate.split_of(e) for e in moved])           # same file name, same half
        self.assertEqual(evaluate.split_of((Path("m"), 3)), evaluate.split_of((Path("other") / "m", 3)))

    def test_split_option_uses_only_that_half(self):
        _, all_legit, all_phish = evaluate.run(self.args())
        _, dev_legit, dev_phish = evaluate.run(self.args("--split", "dev"))
        _, test_legit, test_phish = evaluate.run(self.args("--split", "test"))
        everything = {r["source"] for r in all_legit + all_phish}
        dev = {r["source"] for r in dev_legit + dev_phish}
        test = {r["source"] for r in test_legit + test_phish}
        self.assertEqual(dev | test, everything)
        self.assertEqual(dev & test, set())
        self.assertTrue((self.out / "evaluation_report_dev.md").exists())
        self.assertTrue((self.out / "evaluation_results_test.csv").exists())
        self.assertIn("**dev** half", (self.out / "evaluation_report_dev.md").read_text(encoding="utf-8"))

    def test_content_only_view_and_unfair_comparison_warning(self):
        from email import message_from_bytes
        # legitimate collection WITHOUT authentication headers (like SpamAssassin), phishing WITH them
        for path in self.legit.rglob("*"):
            if path.is_file() and path.name not in ("cmds", "notes.txt"):
                msg = message_from_bytes(path.read_bytes())
                del msg["Authentication-Results"]
                path.write_bytes(msg.as_bytes())
        report, legit, phish = evaluate.run(self.args())
        self.assertIn("Content only", report)
        self.assertIn("not a like-for-like comparison", report)
        self.assertLessEqual(evaluate.flagged(phish, 2, "content_rank"), evaluate.flagged(phish, 2))
        self.assertTrue(all("content_score" in r and "content_verdict" in r for r in legit + phish))
        with open(self.out / "evaluation_results.csv", encoding="utf-8") as handle:
            first = next(csv.DictReader(handle))
        self.assertIn("content_score", first)

    def test_report_names_false_positives_and_misses(self):
        # make a legitimate sample that IS suspicious, and a phishing sample that is clean
        (self.legit / "bad").write_bytes(sample("email1.eml"))
        (self.phish / "clean.eml").write_bytes(sample("email17.eml"))
        report, legit, phish = evaluate.run(self.args("--config", str(HERE / "config.json")))
        self.assertIn("## False positives", report)
        self.assertIn("bad", report)
        self.assertIn("## Missed phishing", report)
        self.assertIn("clean.eml", report)


if __name__ == "__main__":
    unittest.main(verbosity=2)
