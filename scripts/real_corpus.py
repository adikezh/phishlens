"""Scores PhishLens on real mail without storing that mail in the repository.

    python scripts/real_corpus.py convert <dir with the CSV files> <work dir>
    go run ./cmd/phishlens eval --dir <work dir>/nazario/test/eml --expected <work dir>/nazario/test/expected

Source: "Phishing Email Dataset" (CC BY-SA 4.0), files Nazario.csv, Nigerian_Fraud.csv
and SpamAssasin.csv from
https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset
Download them yourself and keep the work directory outside the repository: the letters
hold names and addresses of real people. Checksums, labels and limits are described in
docs/corpus-provenance.md.

The CSV keeps only sender, recipient, date, subject and plain text. Authentication
results, link targets and attachments are lost, so the scores describe text analysis.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import pathlib
import re
import sys
import zipfile
from email.header import Header

SETS = (  # name, file, label to keep (None = all), must be flagged
    ("nazario", "Nazario.csv", None, True),
    ("nigerian", "Nigerian_Fraud.csv", None, True),
    ("ham", "SpamAssasin.csv", "0", False),
)
INSPECT_SHARE = 3  # of 10; only this part may be read while changing rules


def one_line(value: str | None) -> str:
    return " ".join((value or "").split())


def header(value: str) -> str:
    value = one_line(value)
    return value if value.isascii() else Header(value, "utf-8", maxlinelen=10**6).encode()


def mailbox(value: str) -> str:
    match = re.match(r"^(.*?)<([^<>]*)>\s*$", one_line(value))
    if not match:
        return one_line(value)
    name = match.group(1).strip().strip('"')
    shown = header(name) if not name.isascii() or name.startswith("=?") else '"%s"' % name.replace('"', "")
    return f"{shown} <{match.group(2).strip()}>"


def rows(path: pathlib.Path):
    """Kaggle serves single files zipped, under their original name."""
    if zipfile.is_zipfile(path):
        archive = zipfile.ZipFile(path)
        raw = archive.open(archive.infolist()[0])
    else:
        raw = path.open("rb")
    yield from csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8", errors="replace"))


def convert(source: pathlib.Path, work: pathlib.Path) -> None:
    csv.field_size_limit(10**9)
    for name, file, label, flagged in SETS:
        seen: set[str] = set()
        counts = {"look": 0, "test": 0}
        for row in rows(source / file):
            body = (row["body"] or "").strip()
            key = re.sub(r"\W+|\d+", "", (one_line(row["subject"]) + body).lower())
            if (label and row["label"] != label) or len(body) < 40 or not one_line(row["sender"]) or key in seen:
                continue  # unlabelled for us, empty, or a copy of the same campaign
            seen.add(key)
            digest = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()
            part = "look" if int(digest[:8], 16) % 10 < INSPECT_SHARE else "test"
            counts[part] += 1
            target = work / name / part
            for kind in ("eml", "expected"):
                (target / kind).mkdir(parents=True, exist_ok=True)
            domain = re.search(r"@([\w.-]+)", row["sender"])
            lines = [
                "From: " + mailbox(row["sender"]),
                "To: " + (mailbox(row["receiver"]) or "undisclosed-recipients:;"),
                "Subject: " + header(row["subject"]),
            ]
            if one_line(row["date"]).isascii() and one_line(row["date"]):
                lines.append("Date: " + one_line(row["date"]))
            lines += [
                f"Message-ID: <{digest[:16]}@{domain.group(1) if domain else 'unknown.invalid'}>",
                "MIME-Version: 1.0",
                "Content-Type: text/plain; charset=utf-8",
                "Content-Transfer-Encoding: base64",
                "",
                "",
            ]
            eml = "\n".join(lines).encode("ascii", "replace") + base64.encodebytes(body.encode("utf-8", "replace"))
            (target / "eml" / f"{digest[:16]}.eml").write_bytes(eml)
            (target / "expected" / f"{digest[:16]}.json").write_text(json.dumps({"flagged": flagged}), encoding="utf-8")
        print(name, counts)


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "convert":
        sys.exit(__doc__)
    convert(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
