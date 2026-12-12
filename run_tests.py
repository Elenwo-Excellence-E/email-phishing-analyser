#!/usr/bin/env python3
"""Run the detector against samples/expected.csv and the edge cases; report PASS/FAIL.

Usage:  py run_tests.py [samples_folder]       (default: samples)
"""
import csv
import json
import sys
import tempfile
from pathlib import Path

import email_detector_v2 as d

HERE = Path(__file__).resolve().parent
KESTREL_CONFIG = {
    "_comment": "Test configuration for the fictional organisation Kestrel used by the sample emails.",
    "trusted_org_domains": ["kestrel-corp.example"],
    "org_names": ["kestrel"],
    "trusted_vendor_domains": {"swiftfuel": "swiftfuel.example"},
    "approved_third_party_domains": ["hrportal-vendor.example"],
    "trusted_link_domains": [],
    "receiving_server_ids": ["mail.kestrel-corp.example"],
}

# (name, config text, text the error message must contain)
BAD_CONFIGS = [
    ("missing comma", '{"trusted_org_domains": ["a.com" "b.com"]}', "not valid JSON"),
    ("misspelt key", '{"trusted_org_domain": ["a.com"]}', "unknown setting"),
    ("no org domain", '{"trusted_org_domains": []}', "at least one"),
    ("url instead of domain", '{"trusted_org_domains": ["https://a.com/"]}', "not a valid domain"),
    ("webmail trusted", '{"trusted_org_domains": ["gmail.com"]}', "public webmail"),
    ("domain in two lists", '{"trusted_org_domains": ["a.com"], "approved_third_party_domains": ["a.com"]}', "both"),
    ("tiny org name", '{"trusted_org_domains": ["a.com"], "org_names": ["ab"]}', "at least 3"),
    ("list is not a list", '{"trusted_org_domains": "a.com"}', "must be a list"),
]

PHISH_OK = {"MEDIUM RISK", "HIGH RISK"}
LEGIT_OK = {"NO INDICATORS", "LOW RISK"}

# (file, codes that must NOT appear). Each must also run without crashing.
EDGE_CASES = [
    ("empty.eml", []),
    ("headers-only.eml", []),
    ("garbage.eml", []),
    ("broken-html.eml", []),
    ("filelink.eml", ["LINK_MISMATCH", "LINK_LOOKALIKE"]),
    ("forged-auth.eml", []),
    ("approved-lure.eml", []),
    ("attacker-lure.eml", []),  # forged header must be ignored, and the spoof still caught
]
# The edge-case emails live inside this script and are written to samples/edge/ when
# missing, so nothing extra has to be downloaded.
GENUINE_AUTH = ("Authentication-Results: mail.kestrel-corp.example; spf=pass smtp.mailfrom=swiftfuel.example; "
                "dkim=pass header.d=swiftfuel.example; dmarc=pass header.from=swiftfuel.example\n")
EDGE_FILES = {
    "empty.eml": b"",
    "headers-only.eml": b"Subject: hi\n\n",
    "garbage.eml": bytes(range(256)) * 8,
    "broken-html.eml": (
        b"From: A <a@kestrel-corp.example>\nTo: b@kestrel-corp.example\nSubject: broken\n"
        b"Content-Type: text/html\n\n"
        b"<html><a href='https://x.example/a'>unclosed <b>bold <form action=\"https://x.example/f\">"),
    "filelink.eml": (
        GENUINE_AUTH
        + "From: SwiftFuel Accounts <accounts@swiftfuel.example>\nTo: emeka.obi@kestrel-corp.example\n"
          "Subject: Statement\nMessage-ID: <z1@smtp.swiftfuel.example>\nContent-Type: text/html\n\n"
          "<html><body><p>Your statement:</p>"
          "<a href=\"https://files.swiftfuel.example/dl/2208\">invoice.pdf</a></body></html>"
    ).encode("utf-8"),
    "approved-lure.eml": (
        "Authentication-Results: mail.kestrel-corp.example; spf=pass smtp.mailfrom=hrportal-vendor.example; "
        "dkim=pass header.d=hrportal-vendor.example; dmarc=pass header.from=hrportal-vendor.example\n"
        "From: Kestrel HR Portal <notifications@hrportal-vendor.example>\nTo: chidi.eze@kestrel-corp.example\n"
        "Subject: Password reminder\nMessage-ID: <a1@out4.hrportal-vendor.example>\n\n"
        "Your password expires in 7 days. Update it at https://kestrel.hrportal-vendor.example/account\n"
    ).encode("utf-8"),
    "attacker-lure.eml": (
        "Authentication-Results: mail.kestrel-corp.example; spf=pass smtp.mailfrom=evil-portal.example; "
        "dkim=pass header.d=evil-portal.example; dmarc=pass header.from=evil-portal.example\n"
        "From: Account Security <security@evil-portal.example>\nTo: chidi.eze@kestrel-corp.example\n"
        "Subject: Notice\nMessage-ID: <a2@mx.evil-portal.example>\n\n"
        "Please verify your account at https://evil-portal.example/account today.\n"
    ).encode("utf-8"),
    "forged-auth.eml": (
        "Authentication-Results: mx.attacker.example; spf=pass smtp.mailfrom=kestrel-corp.example; "
        "dkim=pass header.d=kestrel-corp.example; dmarc=pass header.from=kestrel-corp.example\n"
        "Received: from relay.attacker.example (203.0.113.5) by mx.attacker.example with ESMTP; "
        "Mon, 30 Nov 2026 10:00:00 +0100\n"
        "From: Ngozi Adebayo <ngozi.adebayo@kestrel-corp.example>\nTo: emeka.obi@kestrel-corp.example\n"
        "Subject: Hello\nMessage-ID: <q@attacker.example>\n\nPlease call me.\n"
    ).encode("utf-8"),
}
# (file -> (code, severity it must have)). Guards both directions: approved senders get the
# quieter score, but an UNKNOWN domain that passes authentication must not.
EDGE_SEVERITY = {
    "approved-lure.eml": ("CREDENTIAL_LURE", "low"),
    "attacker-lure.eml": ("CREDENTIAL_LURE", "medium"),
}
EDGE_MUST_FLAG = {"forged-auth.eml": ["AUTH_HEADER_UNTRUSTED", "TRUSTED_DOMAIN_SPOOF"]}


def check_explanations():
    """Wording findings must show the phrases that triggered them."""
    res = d.analyse(Path(FOLDER) / "email1.eml")
    by_code = {f["code"]: f["message"] for f in res["findings"]}
    wanted = {"SECRECY": "keep this between us", "URGENCY": "'today'", "FINANCIAL": "'transfer'"}
    failures = 0
    print("\nExplanation checks:")
    for code, phrase in wanted.items():
        ok = phrase in by_code.get(code, "")
        failures += not ok
        print("  %-10s shows %-24s %s" % (code, phrase, "PASS" if ok else "FAIL: " + by_code.get(code, "(no finding)")))
    return failures


def check_configs():
    """The config loader must reject mistakes with a clear message and change nothing."""
    failures = 0
    print("\nConfig-file checks:")
    before = list(d.TRUSTED_ORG_DOMAINS)
    with tempfile.TemporaryDirectory() as tmp:
        for name, text, expected in BAD_CONFIGS:
            path = Path(tmp) / "bad.json"
            path.write_text(text, encoding="utf-8")
            try:
                d.load_config(path)
                status = "FAIL: bad config was accepted"
            except ValueError as exc:
                status = "PASS" if expected in str(exc) else "FAIL: unhelpful message: %s" % exc
            except Exception as exc:
                status = "FAIL: crashed with %s" % type(exc).__name__
            if d.TRUSTED_ORG_DOMAINS != before:
                status = "FAIL: a rejected config still changed the settings"
            failures += status != "PASS"
            print("  %-24s %s" % (name, status))
        good = Path(tmp) / "good.json"
        good.write_text('{"trusted_org_domains": ["@Example.COM"], "org_names": [" Acme "]}', encoding="utf-8")
        d.load_config(good)
        ok = d.TRUSTED_ORG_DOMAINS == ["example.com"] and d.ORG_NAMES == ["acme"]
        failures += not ok
        print("  %-24s %s" % ("tidies case and @", "PASS" if ok else "FAIL: not normalised"))
    failures += check_default_config_choice()
    use_kestrel_config()
    return failures


def check_default_config_choice():
    """config.local.json (private) must win over config.json when both exist."""
    import os
    original = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "config.json").write_text("{}", encoding="utf-8")
        os.chdir(tmp)
        try:
            alone = d.find_default_config()
            (Path(tmp) / "config.local.json").write_text("{}", encoding="utf-8")
            both = d.find_default_config()
        finally:
            os.chdir(original)
    ok = alone is not None and alone.name == "config.json" and both is not None \
        and both.name == "config.local.json"
    print("  %-24s %s" % ("local config wins", "PASS" if ok else "FAIL: got %s then %s" % (alone, both)))
    return int(not ok)


def use_kestrel_config():
    path = HERE / "config.json"
    if not path.exists():
        path.write_text(json.dumps(KESTREL_CONFIG, indent=2), encoding="utf-8")
    d.reset_config()
    d.load_config(path)


FOLDER = "samples"


def main(folder="samples"):
    global FOLDER
    FOLDER = folder
    use_kestrel_config()
    folder = Path(folder)
    (folder / "edge").mkdir(parents=True, exist_ok=True)
    for name, data in EDGE_FILES.items():
        if not (folder / "edge" / name).exists():
            (folder / "edge" / name).write_bytes(data)
    failures = 0
    print("%-14s %-9s %-14s %5s  %s" % ("file", "truth", "verdict", "score", "result"))
    with open(folder / "expected.csv", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            try:
                res = d.analyse(folder / row["file"])
            except FileNotFoundError:
                failures += 1
                print("%-14s %-9s %-14s %5s  FAIL: file not found, copy it into %s"
                      % (row["file"], row["truth"], "-", "-", folder))
                continue
            codes = {f["code"] for f in res["findings"]}
            must = [c for c in row["must_flag"].split(";") if c]
            must_not = [c for c in row["must_not_flag"].split(";") if c]
            problems = []
            ok_verdicts = PHISH_OK if row["truth"] == "phishing" else LEGIT_OK
            if res["verdict"] not in ok_verdicts:
                problems.append("verdict " + res["verdict"] + " is wrong for a " + row["truth"] + " email")
            problems += ["missing " + c for c in must if c not in codes]
            problems += ["wrongly raised " + c for c in must_not if c in codes]
            failures += bool(problems)
            print("%-14s %-9s %-14s %5d  %s" % (row["file"], row["truth"], res["verdict"],
                                               res["score"], "PASS" if not problems else "FAIL: " + "; ".join(problems)))
    print("\nEdge cases (must not crash):")
    for name, must_not in EDGE_CASES:
        try:
            res = d.analyse(folder / "edge" / name)
            codes = {f["code"] for f in res["findings"]}
            problems = ["wrongly raised " + c for c in must_not if c in codes]
            problems += ["missing " + c for c in EDGE_MUST_FLAG.get(name, []) if c not in codes]
            if name in EDGE_SEVERITY:
                code, wanted = EDGE_SEVERITY[name]
                got = [f["severity"] for f in res["findings"] if f["code"] == code]
                if got != [wanted]:
                    problems.append("%s severity is %s, wanted %s" % (code, got, wanted))
            status = "PASS" if not problems else "FAIL: " + "; ".join(problems)
        except Exception as exc:
            problems, status = [1], "FAIL: crashed with %s: %s" % (type(exc).__name__, exc)
        failures += bool(problems)
        print("  %-18s %s" % (name, status))
    failures += check_explanations()
    failures += check_configs()
    print("\n%s (%d failure%s)" % ("ALL TESTS PASSED" if not failures else "TESTS FAILED",
                                   failures, "" if failures == 1 else "s"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))
