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
    for item in data["rulesets"]:
        doc = found[item["name"]]
        refs = doc["spec"]["ruleRefs"]
        if len(refs) != 1:
            die(f"{item['name']} has {len(refs)} ruleRefs")
        ref = refs[0]
        if ref.get("group") != "waf.kubewaf.io" or ref.get("kind") != "CrowdSecCollection":
            die(f"{item['name']} ref is {ref.get('group')}/{ref.get('kind')}")
        if ref.get("name"):
            die(f"{item['name']} uses a name list")
        selector = (ref.get("selector") or {}).get("matchLabels") or {}
        key = PREFIX + item["label"]
        if list(selector) != [key] or str(selector[key]) != "true":
            die(f"{item['name']} selector {selector}")
        matched = members.get(item["label"], set())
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
