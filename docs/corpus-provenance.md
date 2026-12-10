# Corpus provenance and accuracy boundary

This document records what is currently included in the repository and what is
required before making a real-world accuracy claim.

## Included corpus

`testdata/eml/` contains 203 messages:

- 3 hand-written demonstration messages;
- 100 deterministic synthetic phishing variants;
- 100 deterministic synthetic clean variants.

The 100 phishing variants differ only in a serial number, and so do the 100
clean ones: with digits removed there are two distinct messages. Treat this set
as regression fixtures with pinned verdicts, not as a corpus. The synthetic messages are useful for regression testing parser and signal
behavior. They are not a representative sample of operational mail and their
macro-F1 score must not be presented as production accuracy.

The expected labels live in `testdata/expected/`. Re-run the offline gate with:

```powershell
go run ./cmd/phishlens eval --dir testdata/eml --expected testdata/expected --min-f1 0.9
```

## Results at a glance

Rules only: no LLM, no reputation services, no network.

| Mail the rules had not seen | Size | v0.2.5 | Now |
|---|---|---|---|
| Real phishing (Nazario, test part) | 1036 | 25% found | **57% found** |
| Real advance-fee letters (test part) | 2045 | 9% found | **70% found** |
| Real ordinary mail (SpamAssassin ham, test part) | 2820 | 8.2% false alarms | **1.3% false alarms** |
| Hand-written holdout, attacks (ru/en/kz) | 40 | 9 found | **17 found** |
| Hand-written holdout, ordinary mail | 40 | 2 false alarms | **0 false alarms** |

With the LLM stage on, hand-written holdout, local `qwen3:1.7b` (the smallest practical
model, CPU only), one run: attacks found 25 of 40 instead of 17, false alarms 1 of 40
instead of 0. The model answered `suspicious` on 25 of 40 ordinary letters, so that
answer carries no information and does not change the verdict; `phishing` with a real
quote does. Median latency was 19 s against the 8 s budget in the example config: on a
machine without a GPU the stage would time out and the product would fall back to rules.
Stronger models have not been measured yet.

## Real mail (not stored here)

Source: [Phishing Email Dataset][kaggle], CC BY-SA 4.0, retrieved 2026-12-10. It is a
compilation of the Nazario, Nigerian Fraud and SpamAssassin corpora. The letters hold
names and addresses of real people, so they stay outside the repository and outside CI.
`scripts/real_corpus.py` rebuilds the evaluation from the downloaded files:

```bash
python scripts/real_corpus.py convert <downloads> <work dir>
go run ./cmd/phishlens eval --dir <work dir>/nazario/test/eml --expected <work dir>/nazario/test/expected
```

| File (as served, zipped) | SHA-256 | Label used |
|---|---|---|
| Nazario.csv | `363880a367b3f824577d417dbbbeb539d80d7b765aca2073e5f2c3d66bb6e16e` | must be flagged |
| Nigerian_Fraud.csv | `d6d19e0ce65b52cfc918b10c7d37e5af534caa1edb8dd053fc190e324b06dcca` | must be flagged |
| SpamAssasin.csv, label 0 | `c6e2b1268beb56d11192ffa976c008e41bb1fe0eb45f351acf2d3ec750b38d13` | must stay clean |

Letters with the same text after removing digits and punctuation are counted once.
A hash of the text sends 30% of each set to `look` and 70% to `test`. Only `look` was
read while changing rules; `test` was scored once, after the last change of a pattern.
One later fix (a warning that contains the word "confirm") moved the test result by one
letter of 1036.

What these numbers do not say:

- The files keep only sender, recipient, subject and plain text. SPF/DKIM/DMARC results,
  link targets and attachments are lost, and they are a large part of what PhishLens
  checks, so the real share of attacks found should be higher.
- The phishing is English mail to one researcher, mostly 2015-2022. The ordinary mail is
  mailing lists from 2002. Neither resembles the inbox of a company in Kazakhstan. A
  pilot on real reports remains the only way to know that figure.

How the first attempt failed: rules tuned on hand-written messages alone *lowered* the
share of real phishing found from 25% to 14%. Do not judge a change by the hand-written
corpus only.

## Realistic corpus (in the repository)

`testdata/realistic/` contains 202 messages, each a separate scenario: brand and
government lures, mailbox and document lures, BEC, invoice fraud, extortion, malware, and
the legitimate mail that resembles them (bank warnings, invoices, newsletters, password
resets, internal notices) in Russian, English and Kazakh. They were written by hand for
this repository, use reserved `.example` domains for attackers and private companies, and
contain no real correspondence. Attachments are inert. This is the only part that covers
Russian, Kazakh, Kazakhstani brands, authentication results and attachments.

Labels say only whether a message must be flagged (`"flagged": true`), because
`suspicious` already stops the reader. `eval` reports attacks found and false alarms.

- `seen/` (122): four rounds whose misses were read and fixed. It guards against
  regressions and says nothing about new mail.
- `holdout/` (80): scored once when written. Its list of misses was seen, but no rule was
  written for them; changes after that came from the real `look` part.

## SpamAssassin and licensing

The Apache SpamAssassin project publishes its Public Corpus with an [official
README][corpus-readme] that gives no clear redistribution grant. The compilation above is
published under CC BY-SA 4.0 by its authors; whether they could relicense the originals is
for a lawyer to say. Nothing from it is redistributed here.

## Import requirements

Any future public or licensed corpus must be added outside the synthetic gate
with a manifest containing, for every source collection:

1. source URL and retrieval date;
2. license or written permission, including the exact text or a durable link;
3. original category mapping and the PhishLens label mapping;
4. a SHA-256 checksum for the downloaded archive and the unpacked files;
5. de-identification/PII handling and any redistribution restrictions;
6. a reproducible command or script that produces the evaluation split.

The benchmark report must show synthetic and external results separately, with
the source, split, label mapping, and exclusions visible. A green synthetic
F1 gate alone is not evidence of real-world accuracy.

[kaggle]: https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset
[corpus-readme]: https://spamassassin.apache.org/old/publiccorpus/readme.html
