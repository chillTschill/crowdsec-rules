#!/usr/bin/env python3
"""Turn `git diff --name-status` lines for rule files into markdown."""

import sys

added: list[str] = []
removed: list[str] = []
changed: list[str] = []


def name_of(path: str) -> str:
    base = path.rsplit("/", 1)[-1]
    if base.endswith(".yaml"):
        return base[: -len(".yaml")]
    return base


for raw in sys.stdin:
    line = raw.rstrip("\n")
    if not line:
        continue
    parts = line.split("\t")
    status = parts[0]
    if status.startswith("A"):
        added.append(name_of(parts[-1]))
    elif status.startswith("D"):
        removed.append(name_of(parts[-1]))
    elif status.startswith(("M", "R", "C")):
        changed.append(name_of(parts[-1]))


def section(title: str, items: list[str]) -> None:
    if not items:
        return
    print(f"### {title}")
    for item in sorted(set(items)):
        print(f"- `{item}`")
    print()


section("Added", added)
section("Removed", removed)
section("Changed", changed)
if not (added or removed or changed):
    print("No rule file changes.")
    print()
