#!/usr/bin/env python3
"""Extract the steps of RFC 8448 §3 and §5 into vector files.

Usage: python3 -I rfc8448.py rfc8448.txt <output dir>

rfc8448.txt is https://www.rfc-editor.org/rfc/rfc8448.txt. For each step
("{server}  derive secret ...") the script writes one record:

    # RFC 8448 §3, line 273
    role = server
    step = derive secret "tls13 c hs traffic"
    PRK = ...
    hash = ...

Field names are the RFC's, with spaces replaced by underscores
("key expanded" -> key_expanded). Values are lowercase hex; "(empty)" and
"0 (all zero octets)" become an empty value. Each value's octet count is
checked against the count the RFC prints. Steps that only say "(same as
...)" are kept with no fields, so the order of the steps is complete.
"""
import re
import sys

SECTIONS = {"3": "Simple 1-RTT Handshake", "5": "HelloRetryRequest"}

STEP = re.compile(r"^   \{(client|server)\}  (.*)$")
FIELD = re.compile(r"^      ([A-Za-z][A-Za-z ]*?) \((\d+) octets?\):\s*(.*)$")
ZERO_SALT = re.compile(r"^      salt:  0 \(all zero octets\)$")


def is_noise(line):
    return (
        not line.strip()
        or line.startswith("RFC 8448")
        or line.startswith("Thomson")
        or "\f" in line
    )


def section_lines(lines, number):
    start = next(i for i, l in enumerate(lines) if l.startswith(f"{number}.  "))
    end = next(
        i for i, l in enumerate(lines) if i > start and re.match(r"^\d+\.  ", l)
    )
    return start, end


def extract(lines, number):
    start, end = section_lines(lines, number)
    records = []
    i = start
    while i < end:
        line = lines[i]
        m = STEP.match(line)
        if m:
            step = m.group(2)
            heading_line = i + 1
            # a heading may continue on the next line ("(same as ...\n  secret)")
            while (
                i + 1 < end
                and lines[i + 1].startswith("      ")
                and not FIELD.match(lines[i + 1])
                and not ZERO_SALT.match(lines[i + 1])
                and lines[i + 1].strip()
            ):
                i += 1
                step += " " + lines[i].strip()
            records.append(
                {"line": heading_line, "role": m.group(1), "step": step, "fields": []}
            )
            i += 1
            continue
        if ZERO_SALT.match(line):
            records[-1]["fields"].append(("salt", ""))
            i += 1
            continue
        m = FIELD.match(line)
        if m:
            name = m.group(1).replace(" ", "_")
            count = int(m.group(2))
            rest = m.group(3).strip()
            octets = [] if rest == "(empty)" else rest.split()
            i += 1
            while len(octets) < count:
                if is_noise(lines[i]):
                    i += 1
                    continue
                octets += lines[i].split()
                i += 1
            assert len(octets) == count, (number, name, len(octets), count)
            assert all(re.fullmatch(r"[0-9a-f]{2}", o) for o in octets), (number, name)
            records[-1]["fields"].append((name, "".join(octets)))
            continue
        i += 1
    return records


def write(records, number, path):
    with open(path, "w") as f:
        f.write(f"# RFC 8448 §{number}, {SECTIONS[number]}: every step, in order.\n")
        f.write("# Extracted by tools/rfc8448.py from\n")
        f.write("# https://www.rfc-editor.org/rfc/rfc8448.txt (fetched 2026-12-09).\n")
        f.write("# Field names are the RFC's with spaces as underscores; values are hex.\n")
        for r in records:
            f.write(f"\n# RFC 8448 §{number}, line {r['line']}\n")
            f.write(f"role = {r['role']}\n")
            f.write(f"step = {r['step']}\n")
            for name, value in r["fields"]:
                f.write(f"{name} = {value}\n")


def main():
    lines = open(sys.argv[1]).read().split("\n")
    for number in SECTIONS:
        records = extract(lines, number)
        write(records, number, f"{sys.argv[2]}/rfc8448_s{number}.txt")
        print(f"§{number}: {len(records)} steps")


if __name__ == "__main__":
    main()
