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

RANK = {"NO INDICATORS": 0, "LOW RISK": 1, "MEDIUM RISK": 2, "HIGH RISK": 3}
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
    ("login-link-newsletter.eml", []),
    ("login-link-lure.eml", []),
    ("german-lure.eml", []),
    ("portuguese-lure.eml", []),
    ("cloud-scam.eml", []),
    ("other-language-ordinary.eml", ["ACCOUNT_THREAT", "CREDENTIAL_LURE"]),
    ("dotless-sender.eml", []),
    ("onmicrosoft-sender.eml", []),
    ("ordinary-sender.eml", ["SENDER_DOMAIN_INVALID", "SENDER_ONMICROSOFT"]),
    ("empty-from.eml", []),
    ("form-plain.eml", []),
    ("form-password.eml", []),
    ("news-lawsuit.eml", ["LEGAL_PRESSURE"]),
    ("list-mail.eml", ["REPLY_TO_MISMATCH", "RETURN_PATH_MISMATCH", "MESSAGE_ID_MISMATCH", "FAKE_THREAD"]),
    ("non-list-reply.eml", []),
    ("list-diversion.eml", []),
    ("outlook-thread.eml", ["FAKE_THREAD"]),
    ("weak-signals.eml", []),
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
    "list-mail.eml": (
        "Return-Path: <bounce-123@lists.example>\nFrom: Alice <alice@alice-mail.example>\n"
        "Reply-To: dev-list@lists.example\nTo: dev-list@lists.example\nSubject: RE: build problem\n"
        "Message-ID: <abc@lists.example>\nList-Id: <dev-list.lists.example>\nPrecedence: bulk\n"
        "In-Reply-To: <earlier@lists.example>\n\nDocs are at http://wiki.example/build\n"
    ).encode("utf-8"),
    "non-list-reply.eml": (
        "Return-Path: <bounce-123@lists.example>\nFrom: Alice <alice@alice-mail.example>\n"
        "Reply-To: dev-list@lists.example\nTo: dev-list@lists.example\nSubject: RE: build problem\n"
        "Message-ID: <abc@lists.example>\n\nDocs are at http://wiki.example/build\n"
    ).encode("utf-8"),
    "list-diversion.eml": (
        "From: Ngozi Adebayo <ngozi.adebayo@kestrel-corp.example>\nReply-To: ngozi@elsewhere.example\n"
        "To: emeka.obi@kestrel-corp.example\nSubject: Hello\nMessage-ID: <z@mail.kestrel-corp.example>\n"
        "List-Id: <fake-list.example>\n\nPlease reply to me.\n"
    ).encode("utf-8"),
    "outlook-thread.eml": (
        "From: Bob <bob@bob-mail.example>\nTo: carol@carol-mail.example\nSubject: RE: lunch\n"
        "Message-ID: <q1@bob-mail.example>\nThread-Index: AcQ1xyzabc=\n\nSee you at one.\n"
    ).encode("utf-8"),
    "weak-signals.eml": (
        "Return-Path: <b@y.example>\nFrom: A <a@x.example>\nTo: c@d.example\nSubject: Notice\n"
        "Message-ID: <1@z.example>\n\nDear customer, this is urgent. Please pay the invoice today at "
        "http://bit.ly/abc\n"
    ).encode("utf-8"),
    "form-plain.eml": (
        "From: News <news@news-site.example>\nTo: a@b.example\nSubject: Weekly news\n"
        "Message-ID: <n1@news-site.example>\nContent-Type: text/html\n\n"
        "<html><body><p>Tell us what you think.</p><form action=\"https://news-site.example/poll\">"
        "<input type=\"text\" name=\"opinion\"><input type=\"submit\"></form></body></html>"
    ).encode("utf-8"),
    "form-password.eml": (
        "From: Support <help@news-site.example>\nTo: a@b.example\nSubject: Sign in\n"
        "Message-ID: <n2@news-site.example>\nContent-Type: text/html\n\n"
        "<html><body><form action=\"https://login-check.example/go\">"
        "<input type=\"text\" name=\"user\"><input type=\"password\" name=\"p\">"
        "</form></body></html>"
    ).encode("utf-8"),
    "news-lawsuit.eml": (
        "From: News <news@news-site.example>\nTo: a@b.example\nSubject: Court report\n"
        "Message-ID: <n3@news-site.example>\n\nThe company faces a lawsuit over its software, and "
        "legal action against Microsoft is expected.\n"
    ).encode("utf-8"),
    "empty-from.eml": (
        "Authentication-Results: spf=none (sender IP is 89.144.44.6) smtp.mailfrom=inventorecfety.co.uk; "
        "dkim=none (message not signed) header.d=none;dmarc=none action=none header.from=;\n"
        "From: \"Facebook\" <>\nTo: a@b.example\nSubject: Your account\n\nPlease log in.\n"
    ).encode("utf-8"),
    "login-link-newsletter.eml": (
        "From: Comics <news@comics-site.example>\nTo: a@b.example\nSubject: Today's strip\n"
        "Message-ID: <c1@comics-site.example>\n\nRead today's strip, or log in to manage your "
        "subscription: https://comics-site.example/account/login.html\n"
    ).encode("utf-8"),
    "login-link-lure.eml": (
        "From: Comics <news@comics-site.example>\nTo: a@b.example\nSubject: Notice\n"
        "Message-ID: <c2@comics-site.example>\n\nPlease verify your account today: "
        "https://comics-site.example/account/login.html\n"
    ).encode("utf-8"),
    "german-lure.eml": (
        "From: Support <service@mail-ok.example>\nTo: a@b.example\nSubject: Wichtig\nMessage-ID: <g1@mail-ok.example>\nContent-Type: text/plain; charset=utf-8\n\nWir haben Ihr Konto gesperrt. Bitte bestätigen Sie Ihre Identität.\n"
    ).encode("utf-8"),
    "portuguese-lure.eml": (
        "From: Aviso <aviso@mail-ok.example>\nTo: a@b.example\nSubject: Alerta\nMessage-ID: <g2@mail-ok.example>\nContent-Type: text/plain; charset=utf-8\n\nSua conta foi suspensa. Verifique sua conta agora.\n"
    ).encode("utf-8"),
    "cloud-scam.eml": (
        "From: Cloud <cloud@mail-ok.example>\nTo: a@b.example\nSubject: Alert\nMessage-ID: <g3@mail-ok.example>\n\nYour photos and videos will be deleted. Your cloud storage is full.\n"
    ).encode("utf-8"),
    "other-language-ordinary.eml": (
        "From: Verlag <post@verlag.example>\nTo: a@b.example\nSubject: Newsletter\nMessage-ID: <g4@verlag.example>\nContent-Type: text/plain; charset=utf-8\n\nIhr Konto-Auszug ist verfügbar. A sua conta de luz chegou. Votre commande est expédiée.\n"
    ).encode("utf-8"),
    "dotless-sender.eml": (
        "From: Correios <correios@correios010758>\nTo: a@b.example\nSubject: Aviso\nMessage-ID: <g5@x.example>\n\nVeja o aviso.\n"
    ).encode("utf-8"),
    "onmicrosoft-sender.eml": (
        "From: Promo <promo@dealfox02.onmicrosoft.com>\nTo: a@b.example\nSubject: Offer\nMessage-ID: <g6@dealfox02.onmicrosoft.com>\n\nBig offer today.\n"
    ).encode("utf-8"),
    "ordinary-sender.eml": (
        "From: Ann <ann@company.co.uk>\nTo: a@b.example\nSubject: Hello\nMessage-ID: <g7@company.co.uk>\n\nSee you Monday.\n"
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
    "form-plain.eml": ("HTML_FORM", "low"),            # an ordinary poll is not a credential trap
    "form-password.eml": ("HTML_FORM", "medium"),      # a password box is
    "login-link-newsletter.eml": ("LINK_CREDENTIAL_PATH", "low"),   # the Dilbert false alarm
    "login-link-lure.eml": ("LINK_CREDENTIAL_PATH", "medium"),      # same link plus a verification demand
    "dotless-sender.eml": ("SENDER_DOMAIN_INVALID", "high"),   # checked against real raw headers (header.from=processo)
    "onmicrosoft-sender.eml": ("SENDER_ONMICROSOFT", "medium"),
    "empty-from.eml": ("MISSING_FROM", "high"),        # a real phishing header seen in the Phishing Pot data
}
# Guards for the mailing-list and weak-signal rules (see email_detector_v2.py)
EDGE_AT_LEAST = {"empty-from.eml": "MEDIUM RISK", "dotless-sender.eml": "MEDIUM RISK", "german-lure.eml": "MEDIUM RISK",
                 "portuguese-lure.eml": "MEDIUM RISK", "cloud-scam.eml": "MEDIUM RISK"}
EDGE_AT_MOST = {"login-link-newsletter.eml": "LOW RISK", "list-mail.eml": "LOW RISK", "weak-signals.eml": "LOW RISK", "outlook-thread.eml": "LOW RISK"}
EDGE_SCORE = {"weak-signals.eml": 10}   # seven weak findings must be capped at 10 points
EDGE_MUST_FLAG = {"forged-auth.eml": ["AUTH_HEADER_UNTRUSTED", "TRUSTED_DOMAIN_SPOOF"],
                  "list-mail.eml": ["LIST_MAIL"],
                  # an ordinary (non-list) message must still get every one of these
                  "non-list-reply.eml": ["REPLY_TO_MISMATCH", "RETURN_PATH_MISMATCH",
                                         "MESSAGE_ID_MISMATCH", "FAKE_THREAD"],
                  # adding a List-Id header must NOT hide a Reply-To that leaves your own domain
                  "list-diversion.eml": ["REPLY_TO_DIVERSION"]}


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


def check_content_only():
    """The 'content only' score must drop authentication rules and nothing else."""
    failures = 0
    print("\nContent-only score checks:")
    parcel = d.analyse(Path(FOLDER) / "email5.eml")           # authentication: SPF pass, DKIM/DMARC none
    ceo = d.analyse(Path(FOLDER) / "email1.eml")              # spoofed domain + CEO-fraud wording
    checks = [
        ("auth rules removed", parcel["content_only"]["score"] < parcel["score"]),
        ("wording stays (BEC)", "BEC_PATTERN" in ceo["content_only"]["critical"]),
        ("spoof not counted", "TRUSTED_DOMAIN_SPOOF" in ceo["critical"]
         and "TRUSTED_DOMAIN_SPOOF" not in ceo["content_only"]["critical"]),
    ]
    for name, ok in checks:
        failures += not ok
        print("  %-24s %s" % (name, "PASS" if ok else "FAIL"))
    return failures


BRAND_CASES = [
    # (From header, expected BRAND_IMPERSONATION severity or None)
    ('"PayPal Security" <service@paypa1-secure.example>', "high"),
    ('"PayPal" <service@paypal.com>', None),
    ('"Amazon" <store-news@amazon.de>', None),
    ('"Microsoft Account Team" <noreply@outlook.com>', "high"),     # consumer mailbox is not Microsoft
    ('"Google" <someone@gmail.com>', "high"),
    ('"Apple Daily" <news@appledaily.example>', "medium"),         # extra words: weaker claim
    ('"Lockergnome Apple Core" <x@lockergnome.example>', None),    # brand is not the leading name
    ('"Correios" <correios@correios>', "high"),
    ('"Detran SP" <x@detran.sp.gov.br>', None),                    # gov.br is official
    ('"Mercado Pago" <x@mercadopago692311735.example>', "high"),
    ('"McAfee\u2122" <x@cyber-secure.it.com>', "high"),
    ('"Facebook" <>', "high"),
    ('"\u1d0d\u1d04\u1d00\ua730\u1d07\u1d07 Alert" <x@alerts-center.example>', "high"),   # small-capital letters
    ('"Amazon \u23f3" <x@newsletter.example>', "high"),           # emoji after the name
    ('"PayPal\u00ae Service" <x@payments.example>', "high"),       # registered-trademark sign
    ('"Ann Smith" <ann@company.example>', None),
]


def check_brands():
    """Brand impersonation: fires on a false claim, stays quiet on official and ordinary senders."""
    failures = 0
    print("\nBrand-claim checks:")
    for header, expected in BRAND_CASES:
        raw = ("From: %s\nTo: a@b.example\nSubject: x\nMessage-ID: <z@m.example>\n\nhello\n" % header).encode("utf-8")
        found = [f["severity"] for f in d.analyse_bytes(raw)["findings"] if f["code"] == "BRAND_IMPERSONATION"]
        ok = (found == [expected]) if expected else not found
        failures += not ok
        print("  %-52s %s" % (header[:52], "PASS" if ok else "FAIL: got %s, wanted %s" % (found, expected)))
    # the table file must load, and bad tables must be refused without changing anything
    count = d.load_brands()
    ok = count >= 50
    failures += not ok
    print("  %-52s %s" % ("brands.json loads (%d brands)" % count, "PASS" if ok else "FAIL"))
    with tempfile.TemporaryDirectory() as tmp:
        for name, text, expected in (
                ("bad json", '{"x": ["a.com" "b.com"]}', "not valid JSON"),
                ("webmail as official", '{"google": ["gmail.com"]}', "public mailbox"),
                ("not a domain", '{"foo": ["https://foo.com/"]}', "not a valid domain"),
                ("empty list", '{"foo": []}', "non-empty list")):
            path = Path(tmp) / "b.json"
            path.write_text(text, encoding="utf-8")
            try:
                d.load_brands(path)
                status = "FAIL: accepted"
            except ValueError as exc:
                status = "PASS" if expected in str(exc) else "FAIL: " + str(exc)
            if len(d._BRAND_TABLE) != count:
                status = "FAIL: bad file changed the table"
            failures += status != "PASS"
            print("  %-52s %s" % ("rejects " + name, status))
    # a broken brands.json must raise, never quietly switch the rule off
    saved = d._BRAND_TABLE
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "brands.json"
        bad.write_text('{"x": ["a.com" "b.com"]}', encoding="utf-8")
        original_file = d.BRANDS_FILE
        d.BRANDS_FILE, d._BRAND_TABLE = bad, None
        try:
            d.brand_claim("PayPal", "evil.example")
            status = "FAIL: broken table was ignored silently"
        except ValueError:
            status = "PASS"
        finally:
            d.BRANDS_FILE, d._BRAND_TABLE = original_file, saved
    failures += status != "PASS"
    print("  %-52s %s" % ("broken brands.json is not silent", status))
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
    # Some tests print names containing unusual characters; a Windows console must not crash on them.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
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
            if name in EDGE_AT_LEAST and RANK[res["content_only"]["verdict"]] < RANK[EDGE_AT_LEAST[name]]:
                problems.append("content-only verdict %s is below %s" % (res["content_only"]["verdict"], EDGE_AT_LEAST[name]))
            if name in EDGE_AT_MOST and RANK[res["verdict"]] > RANK[EDGE_AT_MOST[name]]:
                problems.append("verdict %s is higher than %s" % (res["verdict"], EDGE_AT_MOST[name]))
            if name in EDGE_SCORE and res["score"] != EDGE_SCORE[name]:
                problems.append("score is %d, wanted %d" % (res["score"], EDGE_SCORE[name]))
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
    failures += check_content_only()
    failures += check_brands()
    failures += check_configs()
    print("\n%s (%d failure%s)" % ("ALL TESTS PASSED" if not failures else "TESTS FAILED",
                                   failures, "" if failures == 1 else "s"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))
