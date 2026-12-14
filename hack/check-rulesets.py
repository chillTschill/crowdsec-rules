#!/usr/bin/env python3
"""Fail if groups.yaml or the rendered RuleSets drift from hack/rulesets.py."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hack"))

import rulesets  # noqa: E402

CHART = rulesets.CHART
PREFIX = rulesets.LABEL_PREFIX


def die(message: str) -> None:
    sys.exit(message)


def helm_template(extra: list[str]) -> str:
    cmd = ["helm", "template", "kubewaf-crowdsec", str(CHART), "--namespace", "default", *extra]
    try:
        result = subprocess.run(cmd, check=True, text=True, capture_output=True)
    except FileNotFoundError:
        die("helm is not on PATH")
    except subprocess.CalledProcessError as err:
        sys.stderr.write(err.stderr or "")
        die("helm template failed")
    return result.stdout


def docs_of(text: str) -> list[dict]:
    return [doc for doc in rulesets.yaml.safe_load_all(text) if isinstance(doc, dict)]


def prefix_labels(meta: dict) -> dict[str, str]:
    labels = (meta or {}).get("labels") or {}
    return {key: str(value) for key, value in labels.items() if str(key).startswith(PREFIX)}


def check_labels(docs: list[dict], data: dict) -> None:
    rendered = {}
    for doc in docs:
        if doc.get("kind") != "CrowdSecCollection":
            continue
        name = doc["metadata"]["name"]
        rendered[name] = prefix_labels(doc["metadata"])
    for name, tags in data["collections"].items():
        want = {PREFIX + tag: "true" for tag in tags}
        got = rendered.get(name)
        if got is None:
            die(f"{name} was not rendered")
        if got != want:
            die(f"{name} labels {got} != {want}")
    for name, got in rendered.items():
        if name not in data["collections"] and got:
            die(f"{name} has unexpected ruleset labels {got}")


def match_selector(collections: dict, members: dict[str, set[str]], want: dict, rendered: dict) -> set[str]:
    if "label" in want:
        key = PREFIX + want["label"]
        labels = rendered.get("matchLabels") or {}
        if list(labels) != [key] or str(labels[key]) != "true":
            die(f"chart selector {labels} != {key}")
        names = {name for name, labs in collections.items() if str(labs.get(key)) == "true"}
        if names != members.get(want["label"], set()):
            die(f"label {want['label']} rendered {len(names)} != groups {len(members.get(want['label'], set()))}")
        return names
    key = want["key"]
    exprs = rendered.get("matchExpressions") or []
    if len(exprs) != 1 or exprs[0].get("key") != key or exprs[0].get("operator") != want["operator"]:
        die(f"expression {exprs} != {want}")
    values = [str(value) for value in exprs[0].get("values") or []]
    if values != [str(value) for value in want["values"]]:
        die(f"expression values {values} != {want['values']}")
    return {name for name, labs in collections.items() if str(labs.get(key) or "") in values}


def check_rulesets(docs: list[dict], data: dict) -> None:
    found = {}
    for doc in docs:
        if doc.get("kind") != "RuleSet":
            continue
        labels = prefix_labels(doc["metadata"])
        if PREFIX + "ruleset" not in labels:
            continue
        found[doc["metadata"]["name"]] = doc
    want_names = [item["name"] for item in data["rulesets"]]
    if sorted(found) != sorted(want_names):
        die(f"rendered rulesets {sorted(found)} != {sorted(want_names)}")
    members: dict[str, set[str]] = {}
    for name, tags in data["collections"].items():
        for tag in tags:
            members.setdefault(tag, set()).add(name)
    collections = {
        doc["metadata"]["name"]: doc["metadata"].get("labels") or {}
        for doc in docs
        if doc.get("kind") == "CrowdSecCollection"
    }
    for item in data["rulesets"]:
        doc = found[item["name"]]
        refs = doc["spec"]["ruleRefs"]
        selectors = item["selectors"]
        if len(refs) != len(selectors):
            die(f"{item['name']} has {len(refs)} ruleRefs, want {len(selectors)}")
        matched_sets = []
        for ref, selector in zip(refs, selectors):
            if ref.get("group") != "waf.kubewaf.io" or ref.get("kind") != "CrowdSecCollection":
                die(f"{item['name']} ref is {ref.get('group')}/{ref.get('kind')}")
            if ref.get("name"):
                die(f"{item['name']} uses a name list")
            matched_sets.append(match_selector(collections, members, selector, ref.get("selector") or {}))
        for left, right in zip(matched_sets, matched_sets[1:]):
            overlap = left & right
            if overlap:
                die(f"{item['name']} selectors overlap: {sorted(overlap)[:3]}")
        matched = set().union(*matched_sets) if matched_sets else set()
        if len(matched) != item["count"]:
            die(f"{item['name']} matches {len(matched)}, groups.yaml says {item['count']}")
        if item["count"] > data["maxCollections"] or 1 + item["count"] > 128:
            die(f"{item['name']} does not fit a WAFPolicy")
        labels = prefix_labels(doc["metadata"])
        if labels.get(PREFIX + "ruleset") != item["family"]:
            die(f"{item['name']} family label {labels}")
        if "part" in item and labels.get(PREFIX + "part") != str(item["part"]):
            die(f"{item['name']} part label {labels}")
        summary = (doc["metadata"].get("annotations") or {}).get(PREFIX + "summary")
        if summary != item["summary"]:
            die(f"{item['name']} summary {summary!r}")
        allowed = doc["spec"].get("allowedNamespaces") or {}
        if allowed.get("from") != "Same":
            die(f"{item['name']} allowedNamespaces {allowed}")


def main() -> None:
    data = rulesets.build()
    text = rulesets.render_text(data)
    if rulesets.OUT.read_text() != text:
        die("groups.yaml is stale. Run python3 hack/rulesets.py")
    check_labels(docs_of(helm_template([])), data)
    check_rulesets(docs_of(helm_template([])), data)
    disabled = helm_template(
        [
            "--set",
            "rulesets.vpatch=false",
            "--set",
            "rulesets.wordpress=false",
            "--set",
            "rulesets.genericAttacks=false",
        ]
    )
    docs = docs_of(disabled)
    leftover = [
        doc["metadata"]["name"]
        for doc in docs
        if doc.get("kind") == "RuleSet" and PREFIX + "ruleset" in prefix_labels(doc["metadata"])
    ]
    if leftover:
        die(f"disabled toggles still rendered {leftover}")
    check_labels(docs, data)
    print(f"rulesets ok ({len(data['rulesets'])})")


if __name__ == "__main__":
    main()
