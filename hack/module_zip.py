#!/usr/bin/env python3
"""Build a file:// module proxy for one kubewaf commit.

`go run github.com/kubewaf-io/kubewaf/cmd/csc-convert@<version>` asks the
module proxy for a zip. The proxy and `go` both reject this module: testdata
has strEq.seclang next to streq.seclang. Those files are not used by
csc-convert. Drop the later path of each case-insensitive pair so the pinned
version can be loaded. The converter sources are unchanged.
"""

import argparse
import io
import json
import os
import subprocess
import sys
import tarfile
import zipfile


MODULE = "github.com/kubewaf-io/kubewaf"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--proxy", required=True)
    args = parser.parse_args()

    raw = subprocess.check_output(
        [
            "git",
            "-C",
            args.repo,
            "-c",
            "core.autocrlf=input",
            "-c",
            "core.eol=lf",
            "archive",
            "--format=tar",
            "HEAD",
        ]
    )
    prefix = f"{MODULE}@{args.version}/"
    base = os.path.join(args.proxy, "github.com", "kubewaf-io", "kubewaf")
    vdir = os.path.join(base, "@v")
    os.makedirs(vdir, exist_ok=True)
    zip_path = os.path.join(vdir, f"{args.version}.zip")
    seen: dict[str, str] = {}
    dropped: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive, zipfile.ZipFile(
        zip_path, "w", compression=zipfile.ZIP_DEFLATED
    ) as zf:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            key = member.name.lower()
            if key in seen:
                dropped.append(member.name)
                continue
            seen[key] = member.name
            data = archive.extractfile(member).read()
            info = zipfile.ZipInfo(prefix + member.name)
            info.external_attr = 0o644 << 16
            zf.writestr(info, data)
    if dropped:
        print(
            "module zip dropped case-colliding files: " + ", ".join(dropped),
            file=sys.stderr,
            flush=True,
        )
    when = subprocess.check_output(
        ["git", "-C", args.repo, "log", "-1", "--format=%cI"], text=True
    ).strip()
    info_doc = json.dumps({"Version": args.version, "Time": when}) + "\n"
    with open(os.path.join(vdir, f"{args.version}.info"), "w", encoding="utf-8") as fh:
        fh.write(info_doc)
    with open(os.path.join(base, "@latest"), "w", encoding="utf-8") as fh:
        fh.write(info_doc)
    with open(os.path.join(vdir, "list"), "w", encoding="utf-8") as fh:
        fh.write(args.version + "\n")
    with open(os.path.join(args.repo, "go.mod"), "rb") as src, open(
        os.path.join(vdir, f"{args.version}.mod"), "wb"
    ) as dst:
        dst.write(src.read())


if __name__ == "__main__":
    main()
