"""Usage: python -m jejaklog {ssh,web,windows} FILE [--year 2026] [--out report.md] [--json]"""
import argparse
import json
import re
import sys
from dataclasses import asdict
from pathlib import Path

from .parsers import PARSERS
from .rules import detect

MAX_LINE = 8192


def load(kind, path, year):
    events, total, matched = [], 0, 0
    with open(path, encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, 1):
            total += 1
            if len(line) > MAX_LINE:
                continue
            try:
                found = PARSERS[kind](line.rstrip("\r\n"), number, year)
            except ValueError:
                found = []
            matched += bool(found)
            events += found
    return events, total, matched


def safe(text):
    """Log content is untrusted: keep it from injecting Markdown, HTML or terminal codes."""
    return re.sub(r"[^\w.:@ -]", "?", str(text))[:80]


def report(alerts, name, total, matched):
    out = ["# Laporan deteksi JejakLog", "",
           f"- File: {safe(Path(name).name)}", f"- Baris dibaca: {total}", f"- Baris dikenali: {matched}",
           f"- Alert: {len(alerts)}", ""]
    if not alerts:
        out.append("Tidak ada aturan yang terpicu. Itu bukan bukti bahwa tidak ada serangan.")
    else:
        out += ["| Severity | Aturan | ATT&CK | Subjek | Event | Mulai |", "| --- | --- | --- | --- | --- | --- |"]
        out += [f"| {a.severity} | {a.rule} | {a.technique} | {safe(a.subject)} | {a.count} | {a.first:%Y-%m-%d %H:%M:%S} |" for a in alerts]
        out += ["", "## Tindak lanjut", ""]
        out += [f"- **{a.rule}** ({safe(a.subject)}, baris {', '.join(map(str, a.evidence))}): {a.advice}" for a in alerts]
    return "\n".join(out) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(prog="jejaklog")
    p.add_argument("kind", choices=PARSERS)
    p.add_argument("file")
    p.add_argument("--year", type=int, default=2026, help="syslog lines have no year")
    p.add_argument("--out")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    events, total, matched = load(args.kind, args.file, args.year)
    alerts = detect(events)
    if args.json:
        text = json.dumps([asdict(a) for a in alerts], default=str, indent=2) + "\n"
    else:
        text = report(alerts, args.file, total, matched)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
