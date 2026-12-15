#!/usr/bin/env python3
"""
Measure the phishing detector on labelled folders of real email.

    py evaluate.py --legit datasets\\spamassassin --phish datasets\\phishing_pot

Give it one or more folders of LEGITIMATE mail and one or more folders of PHISHING mail.
It runs the detector on every message and reports:

  * false-positive rate  : legitimate mail wrongly flagged
  * catch rate (recall)  : phishing mail correctly flagged
  * precision            : of everything flagged, how much really was phishing
  * which rules fire on legitimate mail (the false-positive drivers)
  * which phishing mail slipped through
  * 95% confidence intervals (Wilson), because small samples give shaky percentages

It understands a folder of single-message files (.eml, or extension-less files as in the
SpamAssassin and Enron corpora) and mbox files (Nazario, Gmail Takeout). Subfolders are
searched. Nothing is modified, and nothing is sent anywhere.

Every result is shown two ways: "All rules", and "Content only", which switches off the
SPF/DKIM/DMARC-based rules. Public collections rarely keep authentication headers on their
legitimate mail but do on their phishing mail, so "All rules" is not a fair comparison there and
"Content only" is the number to trust.

--split dev|test divides every collection into two fixed halves (by a hash of the file name).
Improve the detector while looking only at "dev", then run "test" once at the end for the
number you report. Tuning on the same mail you report on makes the result look better than it is.

By default NO organisation config is loaded, so only the generic checks are measured
(spoofing, look-alike and display-name checks need your own domains). Pass --config to
include them.

Outputs go to --out-dir (default evaluation_output/): evaluation_report.md and
evaluation_results.csv. Sender and subject are left out unless you add --include-subjects,
so results from private mail are safe to keep.
"""

import argparse
import csv
import hashlib
import mailbox
import math
import random
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from email import message_from_bytes
from pathlib import Path

import email_detector_v2 as detector

RANK = {"NO INDICATORS": 0, "LOW RISK": 1, "MEDIUM RISK": 2, "HIGH RISK": 3}
MAX_BYTES = 25 * 1024 * 1024
SKIP_NAMES = {"cmds", "readme", "readme.txt", "readme.md", "license", "licence", "index", "makefile"}
SKIP_SUFFIXES = {".zip", ".gz", ".bz2", ".tar", ".tgz", ".7z", ".rar", ".csv", ".json", ".md",
                 ".py", ".exe", ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".docx", ".xlsx"}
ENVELOPE = re.compile(rb"^From \S+ +[A-Za-z]{3} +[A-Za-z]{3} +\d{1,2} +\d\d:\d\d:\d\d", re.M)
MAIL_HEADERS = ("from", "subject", "received", "date", "message-id", "to")
AUTH_RULES = detector.AUTH_CODES


# --------------------------------------------------
# READING CORPORA
# --------------------------------------------------

def split_of(entry):
    """'dev' or 'test', fixed for each message whatever machine, folder or sample size is used."""
    path, key = entry
    name = path.name + ("" if key is None else "#%s" % key)
    digest = hashlib.sha1(name.encode("utf-8", "replace")).hexdigest()
    return "dev" if int(digest, 16) % 100 < 50 else "test"


def looks_like_mbox(path):
    """True when the file holds two or more messages separated by 'From ' envelope lines.
    A single message that starts with one envelope line (SpamAssassin style) is NOT an mbox."""
    found = 0
    with open(path, "rb") as handle:
        for line in handle:
            if line.startswith(b"From ") and ENVELOPE.match(line):
                found += 1
                if found >= 2:
                    return True
    return False


def looks_like_email(raw):
    message = message_from_bytes(raw[:65536])
    return any(message.get(h) for h in MAIL_HEADERS)


class Corpus:
    """An index of every message under some folders. Messages are read one at a time."""

    def __init__(self, folders):
        self.entries = []          # (path, key or None)
        self.boxes = {}
        self.skipped = Counter()
        self.unreadable = []       # a few example paths, for the warning message
        for folder in folders:
            root = Path(folder)
            if not root.exists():
                raise FileNotFoundError("Folder not found: %s" % folder)
            paths = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
            for path in paths:
                self._add(path)

    def note_unreadable(self, path):
        self.skipped["unreadable file"] += 1
        if len(self.unreadable) < 5:
            self.unreadable.append(str(path))

    def _add(self, path):
        name = path.name.lower()
        if name.startswith(".") or name in SKIP_NAMES or path.suffix.lower() in SKIP_SUFFIXES:
            self.skipped["not a mail file"] += 1
            return
        try:
            if looks_like_mbox(path):
                box = mailbox.mbox(str(path), create=False)
                keys = list(box.keys())
                self.boxes[path] = box
                self.entries.extend((path, key) for key in keys)
            elif path.stat().st_size > MAX_BYTES:
                self.skipped["too large"] += 1
            else:
                self.entries.append((path, None))
        except OSError:
            # Windows antivirus often blocks single files in phishing collections.
            self.note_unreadable(path)

    def read(self, entry):
        path, key = entry
        return self.boxes[path].get_bytes(key) if key is not None else path.read_bytes()

    @staticmethod
    def name(entry):
        path, key = entry
        return str(path) if key is None else "%s#%s" % (path, key)

    def close(self):
        for box in self.boxes.values():
            box.close()


# --------------------------------------------------
# RUNNING THE DETECTOR
# --------------------------------------------------

def analyse_corpus(label, corpus, limit, rng, include_subjects, show_progress=True, split="all"):
    entries = [e for e in corpus.entries if split == "all" or split_of(e) == split]
    if limit:
        # Shuffle and stop once `limit` real emails have been analysed. Sampling N entries first
        # would come up short whenever some of them turn out not to be email.
        rng.shuffle(entries)
    rows, skipped, started = [], Counter(corpus.skipped), time.time()
    for i, entry in enumerate(entries, 1):
        if limit and len(rows) >= limit:
            break
        try:
            raw = corpus.read(entry)
            if len(raw) > MAX_BYTES:
                skipped["too large"] += 1
                continue
            if not looks_like_email(raw):
                skipped["not a mail file"] += 1
                continue
            result = detector.analyse_bytes(raw, Corpus.name(entry))
        except OSError:
            corpus.note_unreadable(entry[0])
            skipped["unreadable file"] += 1
            continue
        except Exception:
            skipped["analysis error"] += 1
            continue
        findings = result["findings"]
        row = {
            "label": label,
            "source": result["file"],
            "verdict": result["verdict"],
            "rank": RANK[result["verdict"]],
            "score": result["score"],
            "content_score": result["content_only"]["score"],
            "content_verdict": result["content_only"]["verdict"],
            "content_rank": RANK[result["content_only"]["verdict"]],
            "codes": sorted({f["code"] for f in findings if f["severity"] != "info"}),
            "critical": result["critical"],
            "has_auth": bool(result["authentication"]),
            "top": " | ".join(f["message"][:110] for f in findings[:2]),
        }
        if include_subjects:
            row["from"] = result["from_address"]
            row["from_name"] = result["from_name"][:60]
            row["subject"] = result["subject"][:80]
        rows.append(row)
        if show_progress and i % 500 == 0:
            print("  %s: %d / %d (%.0fs)" % (label, i, len(entries), time.time() - started),
                  file=sys.stderr)
    return rows, skipped


# --------------------------------------------------
# STATISTICS
# --------------------------------------------------

def wilson(k, n, z=1.96):
    """95% confidence interval for a proportion k/n (stays sensible for small n and extremes)."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(k, n):
    """'12/340 = 3.5% (95% CI 2.0%-6.1%)'"""
    if n == 0:
        return "n/a (no messages)"
    lo, hi = wilson(k, n)
    return "%d/%d = %.1f%% (95%% CI %.1f%%-%.1f%%)" % (k, n, 100.0 * k / n, 100 * lo, 100 * hi)


def flagged(rows, min_rank, key="rank"):
    return sum(1 for r in rows if r[key] >= min_rank)


def code_table(legit, phish, limit=20):
    legit_counts = Counter(c for r in legit for c in r["codes"])
    phish_counts = Counter(c for r in phish for c in r["codes"])
    codes = sorted(set(legit_counts) | set(phish_counts),
                   key=lambda c: -(legit_counts[c] + phish_counts[c]))[:limit]
    lines = ["| Rule | Legitimate | Phishing |", "|---|---|---|"]
    for c in codes:
        lines.append("| %s | %s | %s |" % (
            c, _share(legit_counts[c], len(legit)), _share(phish_counts[c], len(phish))))
    return lines


def _share(k, n):
    return "%d (%.1f%%)" % (k, 100.0 * k / n) if n else "-"


# --------------------------------------------------
# REPORT
# --------------------------------------------------

def build_report(args, legit, phish, skipped_legit, skipped_phish, config_note, elapsed):
    threshold = RANK[args.threshold]
    n_l, n_p = len(legit), len(phish)
    out = []
    add = out.append
    add("# Evaluation report")
    add("")
    add("Generated %s UTC in %.0f seconds. \"Flagged\" means a verdict of **%s** or higher."
        % (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"), elapsed, args.threshold))
    add("")
    add("Detector settings: " + config_note)
    add("")
    add("Detector version: %s (brands.json: %d brands)" % (
        detector.__version__, len(detector._BRAND_TABLE or [])))
    add("")
    add("Messages used: " + {"all": "every message found.",
                              "dev": "the **dev** half (about 50%, chosen by a fixed hash of each file name). "
                                     "Use it while improving the detector.",
                              "test": "the **test** half (about 50%, chosen by a fixed hash of each file name). "
                                      "Run it once, at the end, for the number you report."}[args.split])
    add("")
    add("## Datasets")
    add("")
    add("| Class | Source folder(s) | Analysed | Skipped |")
    add("|---|---|---|---|")
    add("| Legitimate | %s | %d | %s |" % (", ".join(args.legit_names), n_l, _skips(skipped_legit)))
    add("| Phishing | %s | %d | %s |" % (", ".join(args.phish_names), n_p, _skips(skipped_phish)))
    if args.limit:
        add("")
        add("A random sample of at most %d messages per class was used (seed %d)." % (args.limit, args.seed))
    add("")
    add("## Results")
    add("")
    add("**Content only** switches off the SPF/DKIM/DMARC-based rules. It is the fair column when the "
        "two collections do not both carry authentication headers (see Caveats).")
    add("")
    add("| Measure | All rules | Content only |")
    add("|---|---|---|")
    for label, rows, rank, key_name in (
            ("False-positive rate, flagged at %s+" % args.threshold, legit, threshold, None),
            ("False-positive rate, flagged HIGH", legit, 3, None),
            ("Catch rate (recall), flagged at %s+" % args.threshold, phish, threshold, None),
            ("Catch rate (recall), flagged HIGH", phish, 3, None)):
        n = len(rows)
        add("| %s | %s | %s |" % (label, rate(flagged(rows, rank), n),
                                  rate(flagged(rows, rank, "content_rank"), n)))
    tp, fp = flagged(phish, threshold), flagged(legit, threshold)
    tpc, fpc = flagged(phish, threshold, "content_rank"), flagged(legit, threshold, "content_rank")
    if tp + fp or tpc + fpc:
        add("| Precision at this class mix | %s | %s |" % (
            rate(tp, tp + fp) if tp + fp else "n/a", rate(tpc, tpc + fpc) if tpc + fpc else "n/a"))
    add("")
    if n_l and n_p:
        add("Precision depends on how common phishing is in the mix you test: here %.0f%% of messages "
            "are phishing. Real mailboxes contain far less, so real-world precision would be lower."
            % (100.0 * n_p / (n_l + n_p)))
        add("")

    add("## Verdict distribution")
    add("")
    add("| Verdict | Legitimate (all) | Legitimate (content) | Phishing (all) | Phishing (content) |")
    add("|---|---|---|---|---|")
    for verdict in RANK:
        add("| %s | %s | %s | %s | %s |" % (
            verdict,
            _share(sum(1 for r in legit if r["verdict"] == verdict), n_l),
            _share(sum(1 for r in legit if r["content_verdict"] == verdict), n_l),
            _share(sum(1 for r in phish if r["verdict"] == verdict), n_p),
            _share(sum(1 for r in phish if r["content_verdict"] == verdict), n_p)))
    add("")
    add("## How often each rule fires")
    add("")
    out.extend(code_table(legit, phish))
    add("")
    add("A rule that fires often on legitimate mail is a false-positive driver; a rule that fires "
        "mostly on phishing is doing useful work. Rules that read authentication headers "
        "(AUTH_NOT_PASSED, DKIM_NOT_ALIGNED, TRUSTED_DOMAIN_SPOOF) cannot be judged fairly unless "
        "both collections carry those headers.")
    add("")

    bad = sorted((r for r in legit if r["content_rank"] >= threshold), key=lambda r: -r["content_score"])
    add("## False positives, content only (legitimate mail that was flagged)")
    add("")
    if not bad:
        add("None at this threshold.")
    else:
        drivers = Counter(c for r in bad for c in r["codes"])
        add("Rules present in the flagged legitimate messages: " +
            ", ".join("%s (%d)" % (c, k) for c, k in drivers.most_common(8)) + ".")
        add("")
        add("Highest-scoring examples (open the file to judge each one):")
        add("")
        for r in bad[:args.show]:
            add("- `%s` - %s %d. %s" % (r["source"], r["content_verdict"], r["content_score"], r["top"]))
    add("")

    missed = sorted((r for r in phish if r["content_rank"] < threshold), key=lambda r: r["content_score"])
    add("## Missed phishing, content only (phishing mail that was not flagged)")
    add("")
    if not missed:
        add("None at this threshold.")
    else:
        silent = sum(1 for r in missed if not [c for c in r["codes"] if c not in AUTH_RULES])
        add("%d missed; %d of them triggered no content rule at all." % (len(missed), silent))
        add("")
        add("Lowest-scoring examples:")
        add("")
        for r in missed[:args.show]:
            add("- `%s` - %s %d. %s" % (r["source"], r["content_verdict"], r["content_score"],
                                      r["top"] or "no findings"))
    add("")

    auth_l = sum(1 for r in legit if r["has_auth"])
    auth_p = sum(1 for r in phish if r["has_auth"])
    add("## Caveats")
    add("")
    add("- Authentication results are present in %s of legitimate and %s of phishing messages."
        % (_share(auth_l, n_l), _share(auth_p, n_p)))
    if n_l and n_p and abs(auth_l / n_l - auth_p / n_p) > 0.2:
        add("  That is **not a like-for-like comparison**: rules that read those headers can only fire on "
            "the collection that has them. Trust the **Content only** column.")
    if not args.config:
        add("- No organisation config was loaded, so spoofing, look-alike-domain and display-name "
            "checks were not measured. This report covers the generic content, link and attachment rules.")
    add("- Public collections are old or skewed. The SpamAssassin legitimate mail dates from 2002-2003 "
        "and has few modern receipts, notifications or HTML newsletters, which is where false positives "
        "tend to appear. Phishing collections may contain mislabelled or non-English messages.")
    if args.split != "all":
        add("- Phishing collections contain many near-identical messages from the same campaign. With a "
            "random split, copies land in both halves, so the test half is somewhat easier than "
            "genuinely new mail.")
    blocked = skipped_legit["unreadable file"] + skipped_phish["unreadable file"]
    if blocked:
        add("- %d file(s) could not be opened and were left out. Windows antivirus often blocks single "
            "files in phishing collections, so the phishing numbers may be slightly optimistic or "
            "pessimistic depending on which files were blocked." % blocked)
    add("- Score weights and thresholds were set by judgement, not fitted to these datasets. Do not "
        "tune them on the same mail you then report results on.")
    add("- Confidence intervals show how much a percentage could move with a different sample of mail.")
    return "\n".join(out) + "\n"


def _skips(counter):
    return ", ".join("%d %s" % (v, k) for k, v in counter.items()) or "none"


def write_csv(path, rows, include_subjects):
    fields = ["label", "source", "verdict", "score", "content_verdict", "content_score",
              "codes", "critical", "has_auth", "top_findings"]
    if include_subjects:
        fields += ["from_name", "from", "subject"]
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            line = {"label": r["label"], "source": r["source"], "verdict": r["verdict"],
                    "score": r["score"], "content_verdict": r["content_verdict"],
                    "content_score": r["content_score"], "codes": ";".join(r["codes"]),
                    "critical": ";".join(r["critical"]), "has_auth": r["has_auth"],
                    "top_findings": r["top"]}
            if include_subjects:
                line["from_name"], line["from"], line["subject"] = (
                    r.get("from_name", ""), r.get("from", ""), r.get("subject", ""))
            writer.writerow(line)


# --------------------------------------------------
# COMMAND LINE
# --------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Measure the phishing detector on labelled mail folders.")
    p.add_argument("--legit", nargs="+", required=True, metavar="FOLDER", help="folder(s) of legitimate mail")
    p.add_argument("--phish", nargs="+", required=True, metavar="FOLDER", help="folder(s) of phishing mail")
    p.add_argument("--config", metavar="FILE", help="organisation config (default: none, generic checks only)")
    p.add_argument("--threshold", choices=["MEDIUM RISK", "HIGH RISK"], default="MEDIUM RISK",
                   help="lowest verdict counted as 'flagged' (default MEDIUM RISK)")
    p.add_argument("--limit", type=int, default=0, help="analyse at most N random messages per class")
    p.add_argument("--seed", type=int, default=1, help="random seed for --limit (default 1)")
    p.add_argument("--show", type=int, default=10, help="examples listed per section (default 10)")
    p.add_argument("--split", choices=["all", "dev", "test"], default="all",
                   help="use all mail, or only the fixed 'dev' or 'test' half (see top of this file)")
    p.add_argument("--out-dir", default="evaluation_output")
    p.add_argument("--include-subjects", action="store_true",
                   help="also write sender and subject to the CSV (leave off for private mail)")
    args = p.parse_args(argv)
    args.legit_names = [Path(f).name or str(f) for f in args.legit]
    args.phish_names = [Path(f).name or str(f) for f in args.phish]
    return args


def run(args):
    if args.config:
        detector.reset_config()
        config_note = "organisation config `%s`" % detector.load_config(args.config)
    else:
        detector.reset_config()
        config_note = "no organisation config (generic checks only)"

    try:
        detector.load_brands()
    except FileNotFoundError:
        print("WARNING: brands.json not found, so brand-impersonation checks are OFF.", file=sys.stderr)
    rng = random.Random(args.seed)
    started = time.time()
    legit_corpus, phish_corpus = Corpus(args.legit), Corpus(args.phish)
    try:
        print("Found %d legitimate and %d phishing candidate message(s). Analysing..."
              % (len(legit_corpus.entries), len(phish_corpus.entries)), file=sys.stderr)
        legit, skipped_l = analyse_corpus("legit", legit_corpus, args.limit, rng,
                                          args.include_subjects, split=args.split)
        phish, skipped_p = analyse_corpus("phish", phish_corpus, args.limit, rng,
                                          args.include_subjects, split=args.split)
    finally:
        legit_corpus.close()
        phish_corpus.close()
    for corpus in (legit_corpus, phish_corpus):
        if corpus.unreadable:
            print("WARNING: some files could not be opened and were skipped, for example:\n  "
                  + "\n  ".join(corpus.unreadable), file=sys.stderr)
    if not legit and not phish:
        raise ValueError("No email messages were found in the folders given.")

    report = build_report(args, legit, phish, skipped_l, skipped_p, config_note, time.time() - started)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    suffix = "" if args.split == "all" else "_" + args.split
    (out_dir / ("evaluation_report%s.md" % suffix)).write_text(report, encoding="utf-8")
    write_csv(out_dir / ("evaluation_results%s.csv" % suffix), legit + phish, args.include_subjects)
    return report, legit, phish


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    args = parse_args(argv)
    try:
        report, _, _ = run(args)
    except (OSError, ValueError) as exc:
        print("ERROR:", exc, file=sys.stderr)
        return 2
    print(report)
    suffix = "" if args.split == "all" else "_" + args.split
    print("Saved: %s and %s" % (Path(args.out_dir) / ("evaluation_report%s.md" % suffix),
                                Path(args.out_dir) / ("evaluation_results%s.csv" % suffix)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
