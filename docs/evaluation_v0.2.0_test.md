# Evaluation report

Generated 2026-12-15 10:12 UTC in 1107 seconds. "Flagged" means a verdict of **MEDIUM RISK** or higher.

Detector settings: no organisation config (generic checks only)

Detector version: 0.2.0 (brands.json: 60 brands)

Messages used: the **test** half (about 50%, chosen by a fixed hash of each file name). Run it once, at the end, for the number you report.

## Datasets

| Class | Source folder(s) | Analysed | Skipped |
|---|---|---|---|
| Legitimate | easy_ham_2, easy_ham, hard_ham | 2147 | 3 not a mail file |
| Phishing | email | 6466 | 2 not a mail file |

## Results

**Content only** switches off the SPF/DKIM/DMARC-based rules. It is the fair column when the two collections do not both carry authentication headers (see Caveats).

| Measure | All rules | Content only |
|---|---|---|
| False-positive rate, flagged at MEDIUM RISK+ | 4/2147 = 0.2% (95% CI 0.1%-0.5%) | 4/2147 = 0.2% (95% CI 0.1%-0.5%) |
| False-positive rate, flagged HIGH | 0/2147 = 0.0% (95% CI 0.0%-0.2%) | 0/2147 = 0.0% (95% CI 0.0%-0.2%) |
| Catch rate (recall), flagged at MEDIUM RISK+ | 4489/6466 = 69.4% (95% CI 68.3%-70.5%) | 2320/6466 = 35.9% (95% CI 34.7%-37.1%) |
| Catch rate (recall), flagged HIGH | 1325/6466 = 20.5% (95% CI 19.5%-21.5%) | 255/6466 = 3.9% (95% CI 3.5%-4.4%) |
| Precision at this class mix | 4489/4493 = 99.9% (95% CI 99.8%-100.0%) | 2320/2324 = 99.8% (95% CI 99.6%-99.9%) |

Precision depends on how common phishing is in the mix you test: here 75% of messages are phishing. Real mailboxes contain far less, so real-world precision would be lower.

## Verdict distribution

| Verdict | Legitimate (all) | Legitimate (content) | Phishing (all) | Phishing (content) |
|---|---|---|---|---|
| NO INDICATORS | 286 (13.3%) | 286 (13.3%) | 139 (2.1%) | 304 (4.7%) |
| LOW RISK | 1857 (86.5%) | 1857 (86.5%) | 1838 (28.4%) | 3842 (59.4%) |
| MEDIUM RISK | 4 (0.2%) | 4 (0.2%) | 3164 (48.9%) | 2065 (31.9%) |
| HIGH RISK | 0 (0.0%) | 0 (0.0%) | 1325 (20.5%) | 255 (3.9%) |

## How often each rule fires

| Rule | Legitimate | Phishing |
|---|---|---|
| AUTH_NOT_PASSED | 0 (0.0%) | 5093 (78.8%) |
| LINK_NOT_HTTPS | 1744 (81.2%) | 2990 (46.2%) |
| MESSAGE_ID_MISMATCH | 461 (21.5%) | 3942 (61.0%) |
| URGENCY | 246 (11.5%) | 1591 (24.6%) |
| DKIM_NOT_ALIGNED | 0 (0.0%) | 1418 (21.9%) |
| FINANCIAL | 143 (6.7%) | 1154 (17.8%) |
| REPLY_TO_MISMATCH | 24 (1.1%) | 1248 (19.3%) |
| SENDER_ONMICROSOFT | 0 (0.0%) | 1263 (19.5%) |
| RETURN_PATH_MISMATCH | 18 (0.8%) | 1032 (16.0%) |
| MISSING_FROM | 0 (0.0%) | 1010 (15.6%) |
| SENDER_DOMAIN_INVALID | 0 (0.0%) | 688 (10.6%) |
| BRAND_IMPERSONATION | 0 (0.0%) | 686 (10.6%) |
| LINK_SHORTENER | 3 (0.1%) | 588 (9.1%) |
| ATTACHMENT_PRESENT | 16 (0.7%) | 331 (5.1%) |
| LINK_MISMATCH | 10 (0.5%) | 250 (3.9%) |
| FAKE_THREAD | 113 (5.3%) | 108 (1.7%) |
| LINK_USERINFO | 1 (0.0%) | 164 (2.5%) |
| SENDER_IDN | 0 (0.0%) | 125 (1.9%) |
| GENERIC_GREETING | 2 (0.1%) | 112 (1.7%) |
| OBFUSCATION | 0 (0.0%) | 101 (1.6%) |

A rule that fires often on legitimate mail is a false-positive driver; a rule that fires mostly on phishing is doing useful work. Rules that read authentication headers (AUTH_NOT_PASSED, DKIM_NOT_ALIGNED, TRUSTED_DOMAIN_SPOOF) cannot be judged fairly unless both collections carry those headers.

## False positives, content only (legitimate mail that was flagged)

Rules present in the flagged legitimate messages: LINK_NOT_HTTPS (4), MESSAGE_ID_MISMATCH (3), FAKE_THREAD (2), REPLY_TO_MISMATCH (2), RETURN_PATH_MISMATCH (2), ATTACHMENT (1), ATTACHMENT_PRESENT (1), FINANCIAL (1).

Highest-scoring examples (open the file to judge each one):

- `datasets\spamassassin\easy_ham_2\01187.53063c4a5d1cd337d5c6160f2a5fad8a` - MEDIUM RISK 40. Attachment index.html: HTML/SVG attachment (can carry a fake login page). | Link does not use HTTPS: freshrpms.net
- `datasets\spamassassin\hard_ham\00168.f8f56df10d37e1b1a50747cf9708e8b4` - MEDIUM RISK 40. Displayed link hostname differs from the real destination: arnotts.ie -> www.buy4now.ie | Link points to a raw IP address: 194.69.198.130
- `datasets\spamassassin\hard_ham\00169.251360b0bc97db8a080cc122ce0428fe` - MEDIUM RISK 40. Reply-To (OneIncomeLiving@groups.msn.com) differs from From (abcusa88@hotmail.com). | Subject starts with RE: but the message has no In-Reply-To, References or Thread-Index header, so it is not pa
- `datasets\spamassassin\hard_ham\00170.1a9e4779117adf05e9690401ab6bc6cb` - MEDIUM RISK 40. Reply-To (OneIncomeLiving@groups.msn.com) differs from From (abcusa88@hotmail.com). | Subject starts with RE: but the message has no In-Reply-To, References or Thread-Index header, so it is not pa

## Missed phishing, content only (phishing mail that was not flagged)

4146 missed; 304 of them triggered no content rule at all.

Lowest-scoring examples:

- `datasets\phishing_pot\email\sample-10031.eml` - NO INDICATORS 0. no findings
- `datasets\phishing_pot\email\sample-10112.eml` - NO INDICATORS 0. no findings
- `datasets\phishing_pot\email\sample-10385.eml` - NO INDICATORS 0. No SPF/DKIM/DMARC results found in Authentication-Results.
- `datasets\phishing_pot\email\sample-10404.eml` - NO INDICATORS 0. Mailing-list headers found, so differences in Reply-To, Return-Path and Message-ID are normal and were not sco
- `datasets\phishing_pot\email\sample-10478.eml` - NO INDICATORS 0. Mailing-list headers found, so differences in Reply-To, Return-Path and Message-ID are normal and were not sco
- `datasets\phishing_pot\email\sample-10498.eml` - NO INDICATORS 0. no findings
- `datasets\phishing_pot\email\sample-10629.eml` - NO INDICATORS 0. Authentication did not fully pass: SPF=softfail, DKIM=none, DMARC=fail.
- `datasets\phishing_pot\email\sample-10635.eml` - NO INDICATORS 0. Mailing-list headers found, so differences in Reply-To, Return-Path and Message-ID are normal and were not sco
- `datasets\phishing_pot\email\sample-10640.eml` - NO INDICATORS 0. Authentication did not fully pass: SPF=softfail, DKIM=none, DMARC=fail.
- `datasets\phishing_pot\email\sample-10701.eml` - NO INDICATORS 0. Mailing-list headers found, so differences in Reply-To, Return-Path and Message-ID are normal and were not sco

## Caveats

- Authentication results are present in 0 (0.0%) of legitimate and 6441 (99.6%) of phishing messages.
  That is **not a like-for-like comparison**: rules that read those headers can only fire on the collection that has them. Trust the **Content only** column.
- No organisation config was loaded, so spoofing, look-alike-domain and display-name checks were not measured. This report covers the generic content, link and attachment rules.
- Public collections are old or skewed. The SpamAssassin legitimate mail dates from 2002-2003 and has few modern receipts, notifications or HTML newsletters, which is where false positives tend to appear. Phishing collections may contain mislabelled or non-English messages.
- Phishing collections contain many near-identical messages from the same campaign. With a random split, copies land in both halves, so the test half is somewhat easier than genuinely new mail.
- Score weights and thresholds were set by judgement, not fitted to these datasets. Do not tune them on the same mail you then report results on.
- Confidence intervals show how much a percentage could move with a different sample of mail.
