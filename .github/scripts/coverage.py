#!/usr/bin/env python3
"""Line coverage per module of dtls13, checked against docs/DESIGN.md §9.7.

Reads the JSON summary of `cargo llvm-cov report --json --summary-only`,
adds up the lines of each module (crates/dtls13/src/<module>/), prints a
Markdown table (also appended to $GITHUB_STEP_SUMMARY when it is set) and
exits with 1 if a module is below its target. Run by the `coverage` job of
.github/workflows/ci.yml:

    python3 .github/scripts/coverage.py coverage.json
"""

import json
import os
import sys
from collections import defaultdict

# docs/DESIGN.md §9.7: 90% of the lines for codec, record, fragment, cookie
# and keys; 85% for handshake and cert. Do not lower a target to make the
# check pass: add tests, or change DESIGN.md first.
TARGETS = {
    "codec": 90.0,
    "record": 90.0,
    "fragment": 90.0,
    "cookie": 90.0,
    "keys": 90.0,
    "handshake": 85.0,
    "cert": 85.0,
}

PREFIX = "crates/dtls13/src/"


def module_of(path):
    """The module of a source file of dtls13, or None for other files."""
    path = path.replace("\\", "/")
    at = path.find(PREFIX)
    if at < 0:
        return None
    rest = path[at + len(PREFIX) :]
    return rest.split("/", 1)[0] if "/" in rest else rest.removesuffix(".rs")


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: coverage.py <llvm-cov JSON summary>")
    with open(sys.argv[1], encoding="utf-8") as f:
        report = json.load(f)

    lines = defaultdict(lambda: [0, 0])  # module -> [covered, count]
    for data in report["data"]:
        for file in data["files"]:
            module = module_of(file["filename"])
            if module is None:
                continue
            summary = file["summary"]["lines"]
            lines[module][0] += summary["covered"]
            lines[module][1] += summary["count"]

    rows = []
    failed = []
    for module in sorted(set(lines) | set(TARGETS)):
        covered, count = lines.get(module, (0, 0))
        percent = 100.0 * covered / count if count else 0.0
        target = TARGETS.get(module)
        if target is None:
            status = "(no target)"
        elif count and percent >= target:
            status = "ok"
        else:
            status = "**below target**"
            failed.append(module)
        target_text = f"{target:.0f}%" if target is not None else "-"
        rows.append(f"| `{module}` | {covered} / {count} | {percent:.2f}% | {target_text} | {status} |")

    total_covered = sum(c for c, _ in lines.values())
    total_count = sum(n for _, n in lines.values())
    total = 100.0 * total_covered / total_count if total_count else 0.0

    out = [
        "## Line coverage of dtls13 by module",
        "",
        "Targets from docs/DESIGN.md §9.7.",
        "",
        "| Module | Lines covered | Coverage | Target | |",
        "|---|---:|---:|---:|---|",
        *rows,
        f"| all of `crates/dtls13/src` | {total_covered} / {total_count} | {total:.2f}% | | |",
        "",
    ]
    if failed:
        out.append("Below target: " + ", ".join(f"`{m}`" for m in failed))
        out.append("")
    text = "\n".join(out)
    print(text)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    if failed:
        for m in failed:
            print(f"::error::coverage of {m} is below its target of {TARGETS[m]:.0f}%")
        sys.exit(1)


if __name__ == "__main__":
    main()
