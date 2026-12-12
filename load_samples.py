#!/usr/bin/env python3
"""
Upload the sample .eml files into a folder of a TEST mailbox, so the scanner has
something to read. This is the only script in the project that writes to a mailbox.

    py load_samples.py --host imap.gmail.com --user yourtest@gmail.com

Rules built in, to protect real mail:
  * it refuses to write to INBOX (it uses a separate folder, default PhishingTest),
  * it asks you to type YES before adding anything,
  * it only adds messages; it never deletes or edits existing ones.
Use a throwaway mailbox, not your real one.
"""
import argparse
import getpass
import imaplib
import os
import re
import ssl
import sys
import time
from pathlib import Path

from mailbox_scanner import quote_folder

SAMPLE_PATTERN = re.compile(r"^email\d+\.eml$")


def sample_files(folder):
    """The numbered sample emails only (not the edge-case files)."""
    files = [p for p in Path(folder).glob("email*.eml") if SAMPLE_PATTERN.match(p.name)]
    return sorted(files, key=lambda p: int(re.search(r"\d+", p.name).group()))


def to_crlf(raw):
    """IMAP expects CRLF line endings inside messages."""
    return raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def load(imap, folder, files):
    """Create `folder` if needed and append each file. Returns the number added."""
    if folder.strip().upper() == "INBOX":
        raise ValueError("Refusing to write to INBOX. Use a separate test folder.")
    imap.create(quote_folder(folder))   # a 'NO' reply just means it already exists
    added = 0
    for path in files:
        typ, data = imap.append(quote_folder(folder), None, imaplib.Time2Internaldate(time.time()),
                                to_crlf(path.read_bytes()))
        if typ != "OK":
            raise RuntimeError("Server refused %s: %s" % (path.name, data))
        added += 1
    return added


def main(argv=None):
    p = argparse.ArgumentParser(description="Upload sample emails into a TEST mailbox folder.")
    p.add_argument("--host", default=os.environ.get("IMAP_HOST"))
    p.add_argument("--port", type=int, default=993)
    p.add_argument("--user", default=os.environ.get("IMAP_USER"))
    p.add_argument("--folder", default="PhishingTest")
    p.add_argument("--samples", default="samples", help="folder holding email1.eml ... email17.eml")
    args = p.parse_args(argv)
    if not args.host or not args.user:
        p.error("--host and --user are required (or set IMAP_HOST and IMAP_USER)")
    if args.folder.strip().upper() == "INBOX":
        p.error("refusing to write to INBOX; choose a separate test folder")

    files = sample_files(args.samples)
    if not files:
        print("No emailN.eml files found in", args.samples, file=sys.stderr)
        return 2
    print("This will ADD %d messages to folder '%s' of %s on %s." % (len(files), args.folder, args.user, args.host))
    print("Nothing existing is changed or deleted. Use a throwaway mailbox only.")
    if input("Type YES to continue: ").strip() != "YES":
        print("Cancelled.")
        return 1

    password = os.environ.get("IMAP_PASSWORD") or getpass.getpass("IMAP password for %s: " % args.user)
    imap = imaplib.IMAP4_SSL(args.host, args.port, ssl_context=ssl.create_default_context(), timeout=30)
    try:
        imap.login(args.user, password)
        print("Added %d message(s) to '%s'." % (load(imap, args.folder, files), args.folder))
    except (imaplib.IMAP4.error, OSError, RuntimeError) as exc:
        print("ERROR: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2
    finally:
        try:
            imap.logout()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
