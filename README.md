# Email Phishing Indicator Analyser
![tests](https://github.com/Elenwo-Excellence-E/email-phishing-analyser/actions/workflows/tests.yml/badge.svg)

A rule-based Python tool that reads an email and reports the signs of phishing it finds,
with a 0-100 risk score and a plain-English reason for every finding. It can analyse single
`.eml` files or read a mailbox folder through a **read-only** IMAP scanner.

It is built for **triage**: helping a person decide which emails deserve a closer look. It
is not a replacement for a commercial mail filter, and it does not prove an email is safe.

- Standard library only. No `pip install` needed. Needs Python 3.11 or newer.
- Organisation settings live in a JSON file, so one script protects any company.
- Tested against 17 hand-built emails, edge cases and a fake IMAP server, checked on a real Gmail inbox, and evaluated on about 17,000 public emails (0.2% of legitimate mail flagged; 35.9% of phishing flagged on content alone, held-out test half).

## What it checks

| Area | Examples |
|---|---|
| Sender identity | Forged use of your genuine domain, look-alike domains (`swift-fuel` vs `swiftfuel`, `kestrel-corp.test`), display names that claim your organisation or a supplier, free-webmail senders with business names, a blank or invalid sender address (`From: "Facebook" <>`, a domain with no dot), default `*.onmicrosoft.com` sender addresses, display names that claim a well-known brand (PayPal, Microsoft, DHL, Correios...) from a domain that is not theirs |
| Authentication | SPF / DKIM / DMARC results, only from your own mail server's header (a sender can forge the header, so other servers' results are ignored) |
| Routing | Reply-To diverted outside your domain, Return-Path and Message-ID mismatches, unexpected first hop |
| Language | Urgency, secrecy, payment requests, bank-detail changes, account threats (English, German, Portuguese, Spanish, French, Italian), cloud-storage scams, macro instructions, parcel-fee scams, legal threats (each finding names the phrase that triggered it) |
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

## How scoring works

Each finding is worth **30** (high), **15** (medium) or **5** (low) points. Weak (low) findings are
capped at **10 points in total**, because they are common in ordinary mail and tend to appear
together; many weak signals alone never add up to a warning. Verdicts: **MEDIUM** from 30 points,
**HIGH** from 60 points or when a critical finding is present (for example spoofing of your own
domain, a look-alike sender, a CEO-fraud pattern, or a link that shows your domain but goes elsewhere).
Mailing-list mail (List-Id and similar headers) is not penalised for the Reply-To, Return-Path and
Message-ID differences that list software causes, and Outlook-style threading (Thread-Index) counts
as a real conversation.

## Automated tests

Every push and pull request runs all three test suites on Windows and Linux with Python 3.11, 3.12,
3.13 and 3.14 (`.github/workflows/tests.yml`). The tests use no network and no real mailbox. Dependabot
(`.github/dependabot.yml`) proposes a monthly update of the GitHub Actions the workflow uses, because
GitHub retires old action versions from time to time.

## Brand table

`brands.json` lists well-known brands and the domains they genuinely send mail from. An email whose
display name starts with a listed brand ("PayPal Security", "Mercado Pago") but whose sender domain is
not on that brand's list is flagged: **high** when the name is just the brand plus a generic word
(security, support, team...), **medium** when other words follow. Consumer mailbox domains such as
`gmail.com`, `outlook.com` and `icloud.com` are deliberately *not* official for any brand, because anyone
can register an address there. The table is a starting point: if a real brand sends from a domain that is
missing, add it. The loader refuses a table with a syntax error, an invalid domain or a public mailbox
domain, and says so instead of quietly switching the rule off.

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

## Measure accuracy on real mail

`evaluate.py` runs the detector over labelled folders of email and reports the false-positive rate,
the catch rate, precision, 95% confidence intervals, which rules cause false positives, and which
phishing mail slipped through. It reads single-message files (`.eml`, or extension-less files as in
the SpamAssassin corpus) and mbox files, searches subfolders, and never changes anything.

```powershell
py evaluate.py --legit datasets\spamassassin\easy_ham_2 datasets\spamassassin\hard_ham --phish datasets\phishing_pot\email
```

Every result is shown two ways. **All rules** uses everything. **Content only** switches off the rules
that read SPF/DKIM/DMARC headers, because public collections rarely keep those headers on legitimate mail
but do on phishing mail, which makes "All rules" an unfair comparison. Trust the Content-only column.

To avoid fooling yourself, split each collection into two fixed halves with `--split`. Improve the
detector while looking only at `dev`, then run `test` once at the end for the number you report:

```powershell
py evaluate.py --legit ... --phish ... --split dev
py evaluate.py --legit ... --phish ... --split test
```

Output goes to `evaluation_output/`: `evaluation_report.md` (paste-ready) and `evaluation_results.csv`
(one row per message; sender and subject are left out unless you add `--include-subjects`).
Useful options: `--limit 1000` (random sample per class), `--threshold "HIGH RISK"`, `--config FILE`.

Where to get mail (download it yourself into `datasets/`, which is git-ignored; do not redistribute it):

| Use | Source | Notes |
|---|---|---|
| Legitimate | SpamAssassin public corpus, `spamassassin.apache.org/old/publiccorpus/` (`easy_ham`, `easy_ham_2`, `hard_ham`) | 2002-2003 mail. `hard_ham` is legitimate mail that resembles spam. Never use its spam files as phishing |
| Phishing | Phishing Pot, `github.com/rf-peixoto/phishing_pot` | Real phishing as `.eml`, updated regularly. Read its licence. Some entries may be bulk spam |
| Phishing (older) | Nazario phishing corpus (mbox files, one per year) | Hand-screened. Check the author's site for the current download |
| Legitimate (modern) | Your own mail, e.g. a Google Takeout mbox, kept in `private/` | Best test for false positives on receipts and notifications. Publish only the summary numbers |

Without `--config` only the generic checks are measured, because spoofing, look-alike and
display-name checks need your own domains. Public corpora also usually have authentication headers
removed, so SPF/DKIM/DMARC rules are mostly idle there. The report says so.

## Baseline evaluation (first run, before the fixes below)

Run on 4,150 legitimate emails (SpamAssassin easy_ham, easy_ham_2, hard_ham) and 12,860 phishing emails
(Phishing Pot), generic checks only, flagged at MEDIUM or higher:

| Measure | Result |
|---|---|
| Legitimate mail wrongly flagged | 519 / 4,150 = 12.5% |
| Phishing mail flagged | 8,632 / 12,860 = 67.1% |
| Flagged HIGH: legitimate / phishing | 0.1% / 6.5% |

Two problems showed up, and they drove the changes to the scoring:

1. **The comparison was unfair.** 99.7% of the phishing emails carried authentication headers and none of
   the legitimate ones did, so rules that read those headers fired on 79% of phishing and 0% of legitimate
   mail. The evaluation now reports a **Content only** view as well.
2. **Mailing-list mail caused most false alarms.** Over a third of the false positives had the same four
   findings: list software rewrites Reply-To, Return-Path and Message-ID, and 2002-era links used `http`.
   The detector now recognises list mail and caps the total points weak signals can contribute.

## Final evaluation (detector v0.2.0, held-out test half)

While improving the detector I looked only at a fixed "dev" half of each collection. After freezing
version 0.2.0 (git tag `v0.2.0`) I ran the other half, the "test" half, **once**. Same collections,
generic checks only (no organisation config), flagged at MEDIUM or higher:

| Measure | Result |
|---|---|
| Legitimate mail wrongly flagged | 4 / 2,147 = **0.2%** (95% CI 0.1%-0.5%) |
| Phishing flagged, content only | 2,320 / 6,466 = **35.9%** (95% CI 34.7%-37.1%) |
| Phishing flagged HIGH, content only | 255 / 6,466 = 3.9% |
| Phishing flagged, all rules incl. authentication headers | 4,489 / 6,466 = 69.4% (not like-for-like, see below) |

The practice half gave 0.1% and 37.5%, so there was no sign of the result being tuned to the data.
Full report: [`docs/evaluation_v0.2.0_test.md`](docs/evaluation_v0.2.0_test.md).

How to read these numbers:

- **Content only is the fair column.** The phishing collection carries SPF/DKIM/DMARC results in 99.6% of messages and the legitimate collection in none, so rules that read those headers can only fire on phishing. The 69.4% figure is therefore inflated.
- **Part of the "phishing" is ordinary spam.** Phishing Pot also holds casino, dating and health-advert spam. A keyword check on the practice half suggested roughly a third of the missed messages were of that kind, which this tool is not built to catch. Real phishing detection is probably somewhat better than 35.9%, but by how much is unknown.
- **The legitimate mail is from 2002-2003.** Modern newsletters and receipts are full of tracking links and may trigger more false alarms than 0.2%. Test on your own mailbox before relying on that figure.
- **Near-duplicate campaigns** appear in both halves, so the result is somewhat easier than genuinely new mail.
- **A few of the false positives are one mailing-list conversation seen several times** (an MSN group), and one legitimate list message with an `index.html` attachment.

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

- **Measured on public collections only** (see the final evaluation above). Accuracy on modern legitimate mail, and on phishing that arrives with realistic authentication headers, has not been measured. Treat the content-only figures as the honest ones.
- Score weights are judgement calls, not fitted values. Tune `SEVERITY_POINTS` and the verdict thresholds for your own mail.
- A differently worded bank-change request can slip past the phrase rules. A genuine supplier changing bank details is also rated HIGH on purpose: verify through a known contact before paying.
- Look-alike detection only protects names you list. Short or common words in `org_names` cause false positives.
- Authentication results are read from headers, not verified by the tool. They are only as trustworthy as your mail server.
- It never opens attachments or visits links, so it cannot judge their content.

## Project layout

```
email_detector_v2.py    the analyser (also importable: analyse(), analyse_bytes())
mailbox_scanner.py      read-only IMAP scanner
evaluate.py             measures false-positive and catch rates on labelled mail folders
load_samples.py         uploads sample emails to a TEST mailbox
config.example.json     blank configuration template (copy to config.local.json)
config.json             configuration for the fictional sample organisation
config.gmail-test.json  example config for scanning a Gmail test inbox
brands.json             well-known brands and the domains they really send from (edit to extend)
LICENSE                 MIT licence
.gitignore              keeps scan results, state files and real configs out of git
run_tests.py            sample, edge-case, explanation and config tests
test_scanner.py         scanner tests using a fake IMAP server
test_evaluate.py        evaluation-script tests (mbox handling, statistics, sampling)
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
