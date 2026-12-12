#!/usr/bin/env python3
"""
Read-only IMAP mailbox scanner for the phishing detector.

It connects to one mailbox folder, runs every NEW message through the detector and writes
one JSON line per message to a results file. It never changes the mailbox:

  * the folder is opened read-only (no flags such as "seen" are altered),
  * messages are fetched with BODY.PEEK,
  * a guard class refuses any IMAP command except SEARCH and FETCH,
  * nothing is deleted, moved, tagged or marked.

Typical use (password is read from the IMAP_PASSWORD variable or typed at a hidden prompt;
it is deliberately NOT a command-line option, because those end up in shell history):

    py mailbox_scanner.py --host imap.example.com --user security@yourcompany.com --config config.json
    py mailbox_scanner.py --host imap.example.com --user security@yourcompany.com --watch 300

Good first setup: create a shared mailbox such as phishing@yourcompany.com, ask staff to
forward suspicious mail there, and point this scanner at it.

Limits: this uses a username and password (an app password for Gmail). Microsoft 365
disabled basic-auth IMAP, so Exchange Online needs OAuth2 or the Graph API instead.
Results contain sender, subject and findings, so protect the results file like mail.
"""

import argparse
import getpass
import imaplib
import json
import os
import re
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import email_detector_v2 as detector

DEFAULT_STATE = Path.home() / ".phishing_scanner_state.json"
RANK = {"NO INDICATORS": 0, "LOW RISK": 1, "MEDIUM RISK": 2, "HIGH RISK": 3}
ALLOWED_FETCH_ITEMS = {"(RFC822.SIZE)", "(BODY.PEEK[])"}


# --------------------------------------------------
# SAFETY GUARD
# --------------------------------------------------

class ReadOnlyIMAP:
    """Wraps an IMAP connection and refuses everything that could change the mailbox."""

    def __init__(self, imap):
        self._imap = imap

    def select(self, mailbox):
        return self._imap.select(mailbox, readonly=True)

    def response(self, code):
        return self._imap.response(code)

    def uid(self, command, *args):
        command = command.upper()
        if command == "SEARCH":
            return self._imap.uid("SEARCH", *args)
        if command == "FETCH":
            if not args or str(args[-1]).upper() not in ALLOWED_FETCH_ITEMS:
                raise PermissionError("Read-only scanner: FETCH is only allowed for "
                                      "BODY.PEEK[] and RFC822.SIZE, not %r" % (args[-1:],))
            return self._imap.uid("FETCH", *args)
        raise PermissionError("Read-only scanner: IMAP command %s is not allowed" % command)

    def logout(self):
        return self._imap.logout()


# --------------------------------------------------
# STATE AND OUTPUT
# --------------------------------------------------

def quote_folder(name):
    """IMAP folder names containing spaces or quotes must be quoted."""
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def load_state(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except (json.JSONDecodeError, OSError):
        print("WARNING: state file %s is unreadable; starting with a fresh state." % path,
              file=sys.stderr)
        return {}


def save_state(path, state):
    """Write via a temporary file so a crash can never leave a half-written state file."""
    path = Path(path)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(temp, path)


def append_results(path, records):
    with open(path, "a", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


# --------------------------------------------------
# SCANNING
# --------------------------------------------------

def _raw_message(data):
    """Pull the message bytes out of imaplib's FETCH response structure."""
    for item in data or []:
        if isinstance(item, tuple) and len(item) >= 2:
            return item[1]
    return None


def _build_record(uid, folder, result):
    """Keep only what a reviewer needs. The message body itself is never stored."""
    return {
        "uid": uid,
        "folder": folder,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "verdict": result["verdict"],
        "score": result["score"],
        "critical": result["critical"],
        "from_name": result["from_name"],
        "from_address": result["from_address"],
        "subject": result["subject"],
        "primary_finding": result["primary_finding"],
        "authentication": result["authentication"],
        "attachments": [a["filename"] for a in result["attachments"]],
        "findings": [{"severity": f["severity"], "code": f["code"], "message": f["message"]}
                     for f in result["findings"]],
        "config": result["config"],
    }


def scan_folder(imap, folder, saved, limit=50, max_bytes=25 * 1024 * 1024):
    """Scan new messages in `folder`. Returns (records, new_state_for_this_folder).

    First run: scans only the newest `limit` messages (not the whole history).
    Later runs: scans messages with a UID above the last one seen, oldest first.
    """
    typ, info = imap.select(quote_folder(folder))
    if typ != "OK":
        raise RuntimeError("Could not open folder %r: %s" % (folder, info))
    typ, data = imap.response("UIDVALIDITY")
    uidvalidity = int(data[0]) if data and data[0] else 0

    saved = saved or {}
    first_run = saved.get("uidvalidity") != uidvalidity  # also true if the server renumbered
    last_uid = 0 if first_run else int(saved.get("last_uid", 0))

    criteria = "ALL" if first_run else "UID %d:*" % (last_uid + 1)
    typ, data = imap.uid("SEARCH", None, criteria)
    found = sorted(int(x) for x in (data[0] or b"").split())
    # "UID n:*" always returns the newest message even when n is beyond it, so filter.
    found = [u for u in found if u > last_uid]

    if first_run:
        todo = found[-limit:]
        new_last = max(found) if found else 0
    else:
        todo = found[:limit]
        new_last = max(todo) if todo else last_uid

    records = []
    for uid in todo:
        try:
            typ, size_data = imap.uid("FETCH", str(uid), "(RFC822.SIZE)")
            size_match = re.search(rb"RFC822\.SIZE (\d+)", b" ".join(
                x if isinstance(x, bytes) else x[0] for x in size_data or []))
            if size_match and int(size_match.group(1)) > max_bytes:
                records.append({"uid": uid, "folder": folder, "skipped": "message too large"})
                continue
            typ, body_data = imap.uid("FETCH", str(uid), "(BODY.PEEK[])")
            raw = _raw_message(body_data)
            if raw is None:
                records.append({"uid": uid, "folder": folder, "error": "empty fetch response"})
                continue
            result = detector.analyse_bytes(raw, "%s#%d" % (folder, uid))
            records.append(_build_record(uid, folder, result))
        except Exception as exc:  # one bad message must not stop the scan
            records.append({"uid": uid, "folder": folder,
                            "error": "%s: %s" % (type(exc).__name__, exc)})
    return records, {"uidvalidity": uidvalidity, "last_uid": new_last}


# --------------------------------------------------
# COMMAND LINE
# --------------------------------------------------

def print_summary(records, min_rank, show_all):
    flagged = [r for r in records if RANK.get(r.get("verdict"), -1) >= min_rank]
    shown = records if show_all else flagged
    if shown:
        print("%-8s %-14s %5s  %-28s %s" % ("UID", "VERDICT", "SCORE", "FROM", "SUBJECT"))
    for r in shown:
        if "verdict" in r:
            print("%-8s %-14s %5d  %-28s %s" % (r["uid"], r["verdict"], r["score"],
                  detector.show(r["from_address"])[:28], detector.show(r["subject"])[:60]))
        else:
            print("%-8s %-14s %5s  %s" % (r["uid"], "NOT SCANNED", "-",
                                          r.get("error") or r.get("skipped")))
    counts = {v: sum(1 for r in records if r.get("verdict") == v) for v in RANK}
    problems = sum(1 for r in records if "verdict" not in r)
    print("Scanned %d message(s): %d high, %d medium, %d low, %d clean%s" % (
        len(records), counts["HIGH RISK"], counts["MEDIUM RISK"], counts["LOW RISK"],
        counts["NO INDICATORS"], (", %d not scanned" % problems) if problems else ""))


def connect(host, port, user, password):
    # Pass a context explicitly: older Python versions do not verify the server
    # certificate by default for IMAP4_SSL.
    imap = imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=30)
    imap.login(user, password)
    return imap


def run_once(args, password):
    imap = connect(args.host, args.port, args.user, password)
    try:
        guarded = ReadOnlyIMAP(imap)
        state = load_state(args.state)
        key = "%s|%s|%s" % (args.host, args.user, args.folder)
        records, new_state = scan_folder(guarded, args.folder, state.get(key),
                                         args.limit, int(args.max_size_mb * 1024 * 1024))
        append_results(args.out, records)
        state[key] = new_state
        save_state(args.state, state)
    finally:
        try:
            imap.logout()
        except Exception:
            pass
    print_summary(records, RANK[args.min_risk], args.all)
    return records


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Read-only IMAP scanner for the phishing detector.")
    p.add_argument("--host", default=os.environ.get("IMAP_HOST"), help="IMAP server (or IMAP_HOST)")
    p.add_argument("--port", type=int, default=993)
    p.add_argument("--user", default=os.environ.get("IMAP_USER"), help="login name (or IMAP_USER)")
    p.add_argument("--folder", default="INBOX")
    p.add_argument("--limit", type=int, default=50, help="max messages per run (default 50)")
    p.add_argument("--max-size-mb", type=float, default=25)
    p.add_argument("--out", default="scan_results.jsonl", help="results file, one JSON per line")
    p.add_argument("--state", default=str(DEFAULT_STATE), help="remembers the last UID scanned")
    p.add_argument("--config", metavar="FILE", help="detector config (default: config.json)")
    p.add_argument("--min-risk", choices=["LOW RISK", "MEDIUM RISK", "HIGH RISK"],
                   default="MEDIUM RISK", help="lowest verdict printed on screen")
    p.add_argument("--all", action="store_true", help="print every scanned message")
    p.add_argument("--watch", type=int, metavar="SECONDS",
                   help="keep running and re-check every N seconds (minimum 60)")
    args = p.parse_args(argv)
    if not args.host or not args.user:
        p.error("--host and --user are required (or set IMAP_HOST and IMAP_USER)")
    if args.limit < 1:
        p.error("--limit must be at least 1")
    if args.watch is not None and args.watch < 60:
        p.error("--watch must be 60 seconds or more, to avoid hammering the mail server")
    return args


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
    args = parse_args(argv)
    try:
        message = detector.configure(args.config)
    except (OSError, ValueError) as exc:
        print("CONFIG ERROR:", exc, file=sys.stderr)
        return 2
    print(message, file=sys.stderr if message.startswith("WARNING") else sys.stdout)

    password = os.environ.get("IMAP_PASSWORD") or getpass.getpass("IMAP password for %s: " % args.user)
    while True:
        try:
            run_once(args, password)
        except (imaplib.IMAP4.error, OSError, RuntimeError) as exc:
            print("ERROR: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
            if args.watch is None:
                return 2
        if args.watch is None:
            return 0
        try:
            time.sleep(args.watch)
        except KeyboardInterrupt:
            print("\nStopped.")
            return 0


if __name__ == "__main__":
    sys.exit(main())
