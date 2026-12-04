#!/usr/bin/env python3
"""Rebuild reference/ files from the code blocks in guides/.

The guides are what learners copy, so they are the source of truth. Each file
listed in scripts/guide-reference-map.txt is regenerated from its guide block.
CI then runs opa test / terraform validate against reference/, which means it
is really testing the code learners paste.

  python3 scripts/sync-reference.py           # rewrite reference files
  python3 scripts/sync-reference.py --check   # CI: exit 1 if any are stale
"""
import difflib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAP = ROOT / "scripts" / "guide-reference-map.txt"

FENCE = re.compile(r"^(\s*)```(\w*)\s*$")
# First or second line of a block (second when the first is a shebang).
HEADER = re.compile(r"^\s*(?:#|//)\s*(\S+?\.(?:tf|rego|ya?ml|json|sh|py))\b(.*)$")


def blocks(guide: Path):
    """Yield (path, continued, lines) for each block whose header names a file."""
    lines = guide.read_text().split("\n")
    i = 0
    while i < len(lines):
        m = FENCE.match(lines[i])
        if not m or not m.group(2):
            i += 1
            continue
        indent = len(m.group(1))
        j = i + 1
        while j < len(lines) and not lines[j].strip().startswith("```"):
            j += 1
        body = [l[indent:] if l[:indent].strip() == "" else l for l in lines[i + 1 : j]]
        for k in range(min(2, len(body))):
            h = HEADER.match(body[k])
            if h:
                yield h.group(1), "(continued)" in h.group(2), body
                break
        i = j + 1


def assemble(guide: Path, path: str) -> str:
    parts = []
    for p, continued, body in blocks(guide):
        if p != path:
            continue
        if continued and not parts:
            sys.exit(f"{guide}: '{path} (continued)' has no block before it")
        if not continued and parts:
            sys.exit(f"{guide}: '{path}' appears in two blocks; mark the later one '(continued)'")
        if continued:
            body = body[1:]  # drop the "(continued)" header line
        parts.append("\n".join(l.rstrip() for l in body).strip("\n"))
    if not parts:
        sys.exit(f"{guide}: no code block headed '# {path}'")
    return "\n\n".join(parts) + "\n"


def entries():
    for n, raw in enumerate(MAP.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cols = [c.strip() for c in line.split("|")]
        if len(cols) != 3:
            sys.exit(f"{MAP.name}:{n}: expected 'guide | path | reference'")
        yield cols


def main():
    check = "--check" in sys.argv
    stale = 0
    for guide, path, ref in entries():
        want = assemble(ROOT / guide, path)
        target = ROOT / ref
        have = target.read_text() if target.exists() else ""
        if have == want:
            continue
        stale += 1
        if check:
            print(f"::error file={ref}::{ref} differs from the '{path}' block in {guide}")
            sys.stdout.writelines(
                difflib.unified_diff(
                    have.splitlines(True), want.splitlines(True), f"a/{ref}", f"b/{ref} (from {guide})"
                )
            )
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(want)
            print(f"updated {ref}")
    if check and stale:
        print(f"\n{stale} reference file(s) out of sync. Edit the guide, then run "
              "`python3 scripts/sync-reference.py` and commit both.")
        sys.exit(1)
    if check:
        print("reference/ matches the guides")


if __name__ == "__main__":
    main()
