# Email Phishing Indicator Analyser

A rule-based Python tool that reads an email and reports the signs of phishing it finds,
with a 0-100 risk score and a plain-English reason for every finding. It can analyse single
`.eml` files or read a mailbox folder through a **read-only** IMAP scanner.

It is built for **triage**: helping a person decide which emails deserve a closer look. It
is not a replacement for a commercial mail filter, and it does not prove an email is safe.

- Standard library only. No `pip install` needed (Python 3.9+).
- Organisation settings live in a JSON file, so one script protects any company.
- Tested against 17 hand-built emails, 8 edge cases and a fake IMAP server, then checked on a real Gmail inbox.

## What it checks

| Area | Examples |
|---|---|
| Sender identity | Forged use of your genuine domain, look-alike domains (`swift-fuel` vs `swiftfuel`, `kestrel-corp.test`), display names that claim your organisation or a supplier, free-webmail senders with business names |
| Authentication | SPF / DKIM / DMARC results, only from your own mail server's header (a sender can forge the header, so other servers' results are ignored) |
| Routing | Reply-To diverted outside your domain, Return-Path and Message-ID mismatches, unexpected first hop |
| Language | Urgency, secrecy, payment requests, bank-detail changes, account threats, macro instructions, parcel-fee scams, legal pressure (each finding names the phrase that triggered it) |
| Hidden text | Zero-width characters and look-alike Cyrillic/Greek letters used to slip past keyword filters |
| Links | Shown address differs from the real destination, raw IPs, URL shorteners, punycode, `user@` tricks, credential and card-collection paths, HTML forms |
| Attachments | Macro files, executables, double extensions, archives, HTML attachments, risky files with almost no message text |
| Combined patterns | CEO-fraud pattern, supplier payment redirection, fake `RE:` threads, "Sent from my iPhone" with a scripted mailer |

## Quick start (Windows PowerShell)

```powershell
# analyse one email, or a whole folder of .eml files
py email_detector_v2.py samples\email1.eml
py email_detector_v2.py samples --json

# run the test suites
py run_tests.py samples
py test_scanner.py
```

On Linux or macOS use `python3` instead of `py`.

## Configure it for your organisation

Copy `config.example.json` to **`config.local.json`** and fill in your own details. The tool loads
`config.local.json` automatically when it exists, and falls back to `config.json` (the fictional
sample organisation used by the tests). `config.local.json` is listed in `.gitignore`, so your real
domains can't be committed by accident. Without any config, the organisation-specific checks
(spoofing, look-alikes, display-name claims) are switched off and a warning is printed.

| Setting | Meaning |
|---|---|
| `trusted_org_domains` | Your genuine domains |
| `org_names` | Names staff and attackers use for you (3+ letters) |
| `trusted_vendor_domains` | Suppliers you pay, with their verified domains |
| `approved_third_party_domains` | Services that send for you from their own domain (HR, payroll). Also the only senders whose routine security notices get a lower score |
| `trusted_link_domains` | Other external domains whose links are normal |
| `receiving_server_ids` | The name *your* mail server writes in `Authentication-Results` (for Gmail: `mx.google.com`) |

The loader rejects mistakes with a clear message and changes nothing: a missing comma, a
misspelt setting, a URL where a domain belongs, or a public webmail domain such as `gmail.com`
listed as trusted.

## Scan a mailbox (read-only)

```powershell
py mailbox_scanner.py --host imap.gmail.com --user you@example.com --folder INBOX --config config.json
```

- The password is read from the `IMAP_PASSWORD` variable or a hidden prompt, never from the command line.
- The folder is opened read-only and messages are fetched with `BODY.PEEK`, so nothing is marked read. A guard class refuses every IMAP command except search and fetch.
- It remembers the last message scanned, so repeat runs only read new mail. The first run scans the newest 50 (`--limit`).
- Results go to `scan_results.jsonl`, one JSON object per message: sender, subject, verdict, findings. **Message bodies are not stored.** Treat the file like mail anyway.
- `--watch 300` re-checks every five minutes.

Works with username/password IMAP (for example Gmail with an app password). Microsoft 365 no
longer allows basic-auth IMAP, so Exchange Online would need OAuth2 or the Graph API (not built).
Scanning other people's mail needs the organisation's approval.

`load_samples.py` uploads the sample emails into a **test** mailbox folder so you can try the scanner. It refuses to write to INBOX.

## Results so far

**Hand-built test set (17 emails):** every phishing sample scores MEDIUM or higher, every legitimate sample scores LOW or clean. The set includes harder cases: a compromised genuine supplier, a compromised internal mailbox, hidden-character text, and legitimate emails built to look suspicious (a newsletter, a real invoice, an internal password notice, an approved HR portal).

**Real Gmail inbox test:** emails sent to a test Gmail account were scored from Gmail's own headers.

| Email | Result |
|---|---|
| Plain lunch invitation | 0, clean |
| CEO-fraud style payment request | HIGH 60 (Gmail also filed it as spam) |
| "Verify your account" from a name claiming the organisation | HIGH 80 |
| Link text showing one address but leading to another | HIGH 90 |
| Email with an `.html` attachment and almost no text | MEDIUM 55 |
| Google's own security alert | LOW 5 (after approving `google.com` in the config) |

These emails were written to trigger the detector, so they show it works as designed. They do **not** measure real-world accuracy.

## Limitations

- **Not yet measured on public datasets.** The false-positive and miss rates on real-world mail are unknown. Evaluation against public phishing and legitimate-mail corpora is the next step.
- Score weights are judgement calls, not fitted values. Tune `SEVERITY_POINTS` and the verdict thresholds for your own mail.
- A differently worded bank-change request can slip past the phrase rules. A genuine supplier changing bank details is also rated HIGH on purpose: verify through a known contact before paying.
- Look-alike detection only protects names you list. Short or common words in `org_names` cause false positives.
- Authentication results are read from headers, not verified by the tool. They are only as trustworthy as your mail server.
- It never opens attachments or visits links, so it cannot judge their content.

## Project layout

```
email_detector_v2.py    the analyser (also importable: analyse(), analyse_bytes())
mailbox_scanner.py      read-only IMAP scanner
load_samples.py         uploads sample emails to a TEST mailbox
config.example.json     blank configuration template (copy to config.local.json)
config.json             configuration for the fictional sample organisation
config.gmail-test.json  example config for scanning a Gmail test inbox
LICENSE                 MIT licence
.gitignore              keeps scan results, state files and real configs out of git
run_tests.py            sample, edge-case, explanation and config tests
test_scanner.py         scanner tests using a fake IMAP server
samples/                17 sample emails and expected.csv (the answer key)
```

## Privacy and safety

- Never commit real mail. Keep real `.eml` files in a `private/` folder (git-ignored) and results files (`*.jsonl`) out of the repo.
- Use a throwaway mailbox and an app password while testing, and revoke the password afterwards.
- Only scan mailboxes you own or have written permission to scan.

## License

MIT. See `LICENSE`.

## Disclaimer

Educational and triage use. Indicators are evidence for a human reviewer, not proof. All sample
emails use fictional people and organisations and domains reserved for documentation or testing
(`.example`, `.test`), so nothing in the test data points at a real site.
