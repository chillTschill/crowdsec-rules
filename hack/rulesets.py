#!/usr/bin/env python3
"""Write charts/kubewaf-crowdsec/groups.yaml from the generated collections.

RuleSets select labels under crowdsec-rules.kubewaf.io/. The pinned csc-convert
does not copy hub labels, and hub service is http, so product groups come from
the rule text. A WAFPolicy expands at most 128 objects, so a family bigger
than MAX_COLLECTIONS is split into parts.
"""

import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    import subprocess

    cmd = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "pyyaml"]
    if subprocess.call(cmd) != 0 and subprocess.call(cmd + ["--break-system-packages"]) != 0:
        sys.exit("PyYAML is required")
    import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "charts" / "kubewaf-crowdsec"
FILES = CHART / "files"
SKIP = CHART / "skip.txt"
OUT = CHART / "groups.yaml"

# 128 expanded objects, minus the RuleSet, with a few slots left.
MAX_COLLECTIONS = 120
LABEL_PREFIX = "crowdsec-rules.kubewaf.io/"
MIN_FAMILY = 8

# SQLi, XSS, path traversal / file inclusion, command injection, code injection.
GENERIC_CWES = {89, 79, 80, 22, 23, 24, 73, 98, 77, 78, 94, 917}
CWE_LABELS = [f"CWE-{number}" for number in sorted(GENERIC_CWES)]
UPSTREAM = "crowdsec.kubewaf.io/"

WORDPRESS = re.compile(r"wordpress|\bwp[- ]", re.IGNORECASE)
CWE_RE = re.compile(r"(?i)^cwe\.?(?:cwe-)?(\d+)$")
LABEL_NAME = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")


def die(message: str) -> None:
    sys.exit(message)


def skip_names() -> set[str]:
    names: set[str] = set()
    for raw in SKIP.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        names.add(line.split()[0])
    return names


def parse_cwes(entries) -> set[int]:
    found: set[int] = set()
    for entry in entries or []:
        match = CWE_RE.match(str(entry).strip())
        if match:
            found.add(int(match.group(1)))
    return found


def load_rows() -> list[dict]:
    skipped = skip_names()
    rows = []
    for path in sorted(FILES.glob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if not isinstance(doc, dict) or doc.get("kind") != "CrowdSecCollection":
                continue
            name = doc["metadata"]["name"]
            if name in skipped:
                continue
            spec = doc.get("spec") or {}
            rules = spec.get("appsec-rules") or []
            texts = [name, spec.get("description") or ""]
            cwes: set[int] = set()
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                texts.append(rule.get("description") or "")
                labels = rule.get("labels") or {}
                if isinstance(labels, dict):
                    texts.append(labels.get("label") or "")
                    cwes |= parse_cwes(labels.get("classification"))
            meta = (doc.get("metadata") or {}).get("labels") or {}
            rows.append(
                {
                    "name": name,
                    "text": "\n".join(texts),
                    "cwes": cwes,
                    "cwe_label": meta.get(UPSTREAM + "cwe") or "",
                }
            )
    return rows


def chunks(names: list[str]) -> list[list[str]]:
    ordered = sorted(names)
    return [ordered[i : i + MAX_COLLECTIONS] for i in range(0, len(ordered), MAX_COLLECTIONS)]


def selectors_for(family: str, label: str, rows: list[dict]) -> tuple[list[dict], list[str]]:
    """Return RuleSet selectors and the names that still need a chart label.

    A single crowdsec.kubewaf.io/cwe value can select generic attacks. csc-convert
    omits that label when a collection has more than one CWE, or when the hub
    prefix is not cwe. Those names keep the chart label. The two selectors are
    disjoint, so a policy does not include the same collection twice.
    """
    if family != "generic-attacks":
        return [{"label": label}], [row["name"] for row in rows]
    wanted = set(CWE_LABELS)
    direct = [row["name"] for row in rows if row["cwe_label"] in wanted]
    rest = [row["name"] for row in rows if row["cwe_label"] not in wanted]
    selectors: list[dict] = []
    if direct:
        selectors.append(
            {"key": UPSTREAM + "cwe", "operator": "In", "values": list(CWE_LABELS)}
        )
    if rest:
        selectors.append({"label": label})
    if not selectors:
        die(f"{family} produced no selector")
    return selectors, rest


def yquote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build() -> dict:
    _self_check()
    rows = load_rows()
    by_name = {row["name"]: row for row in rows}

    families = [
        ("vpatch", "vpatch", "Virtual patching", lambda row: row["name"].startswith("crowdsecurity-vpatch-"), False),
        ("wordpress", "wordpress", "WordPress", lambda row: WORDPRESS.search(row["text"]) is not None, True),
        (
            "generic-attacks",
            "genericAttacks",
            "SQLi, XSS, path traversal, and command or code execution",
            lambda row: bool(row["cwes"] & GENERIC_CWES),
            True,
        ),
    ]

    rulesets = []
    membership: dict[str, list[str]] = {}
    for family, toggle, title, predicate, use_min in families:
        names = [row["name"] for row in rows if predicate(row)]
        if use_min and len(names) < MIN_FAMILY:
            print(f"skip {family}: {len(names)} collections", file=sys.stderr)
            continue
        if not names:
            continue
        parts = chunks(names)
        if family == "vpatch":
            seen: set[str] = set()
            for part in parts:
                overlap = seen.intersection(part)
                if overlap:
                    die(f"vpatch parts overlap: {sorted(overlap)[:3]}")
                seen.update(part)
            if seen != set(names):
                die("vpatch parts do not cover every virtual-patching collection")
        nparts = len(parts)
        for index, part in enumerate(parts, start=1):
            label = family if nparts == 1 else f"{family}-{index}"
            if not LABEL_NAME.match(label) or len(label) > 63:
                die(f"bad label {label}")
            name = f"crowdsec-{label}"
            if not LABEL_NAME.match(name) or len(name) > 253:
                die(f"bad ruleset name {name}")
            if nparts == 1:
                summary = f"{title} ({len(part)} collections, {part[0]} to {part[-1]})."
            else:
                summary = (
                    f"{title}, part {index} of {nparts} "
                    f"({len(part)} collections, {part[0]} to {part[-1]})."
                )
            selectors, tagged = selectors_for(family, label, [by_name[member] for member in part])
            item = {
                "name": name,
                "toggle": toggle,
                "family": family,
                "count": len(part),
                "summary": summary,
                "selectors": selectors,
            }
            if nparts > 1:
                item["part"] = index
                item["parts"] = nparts
            if not 1 <= item["count"] <= MAX_COLLECTIONS:
                die(f"{name} has {item['count']} collections")
            # The RuleSet is one expanded object. Selectors are not.
            if 1 + item["count"] > 128:
                die(f"{name} exceeds the 128 object expansion cap")
            rulesets.append(item)
            for member in tagged:
                if member not in by_name:
                    die(f"{member} is not an installed collection")
                membership.setdefault(member, []).append(label)

    for tags in membership.values():
        tags.sort()

    return {
        "labelPrefix": LABEL_PREFIX,
        "maxCollections": MAX_COLLECTIONS,
        "rulesets": rulesets,
        "collections": {name: membership[name] for name in sorted(membership)},
    }


def render_text(data: dict) -> str:
    lines = [
        "# Generated by hack/rulesets.py. Do not edit.",
        f"labelPrefix: {yquote(data['labelPrefix'])}",
        f"maxCollections: {data['maxCollections']}",
        "rulesets:",
    ]
    for item in data["rulesets"]:
        lines.append(f"  - name: {item['name']}")
        lines.append(f"    toggle: {item['toggle']}")
        lines.append(f"    family: {item['family']}")
        lines.append(f"    count: {item['count']}")
        if "part" in item:
            lines.append(f"    part: {item['part']}")
            lines.append(f"    parts: {item['parts']}")
        lines.append(f"    summary: {yquote(item['summary'])}")
        lines.append("    selectors:")
        for selector in item["selectors"]:
            if "label" in selector:
                lines.append(f"      - label: {selector['label']}")
                continue
            lines.append(f"      - key: {selector['key']}")
            lines.append(f"        operator: {selector['operator']}")
            lines.append("        values:")
            for value in selector["values"]:
                lines.append(f"          - {value}")
    lines.append("collections:")
    for name, tags in data["collections"].items():
        lines.append(f"  {name}:")
        for tag in tags:
            lines.append(f"    - {tag}")
    lines.append("")
    return "\n".join(lines)


def _self_check() -> None:
    if parse_cwes(["cwe.CWE-89", "attack.T1190", "CWE.22"]) != {89, 22}:
        die("cwe parser failed")
    if parse_cwes(["attack.T1190"]) != set():
        die("cwe parser matched a non-cwe")
    if WORDPRESS.search("WordPress plugin") is None or WORDPRESS.search("WP Automatic - x") is None:
        die("wordpress matcher failed")
    if WORDPRESS.search("Apache Struts path traversal") is not None:
        die("wordpress matcher was too broad")


def main() -> None:
    data = build()
    OUT.write_text(render_text(data))
    for item in data["rulesets"]:
        print(f"{item['name']}\t{item['count']}\t{item['toggle']}")


if __name__ == "__main__":
    main()
