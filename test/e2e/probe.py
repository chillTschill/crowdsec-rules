#!/usr/bin/env python3
"""Send one probe and print the HTTP status code.

http.client does not add a User-Agent. curl 8.18 on GitHub runners still
sends User-Agent: curl/<version> when asked to clear it, so the
experimental-no-user-agent rule never matches.
"""

import argparse
import base64
import http.client
import sys


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--connect-host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--method", default="GET")
    parser.add_argument("--path", default="/")
    parser.add_argument("--http-host", default="www.example.com")
    parser.add_argument("--clear-ua", choices=("true", "false"), default="false")
    parser.add_argument("--headers-b64", default="")
    parser.add_argument("--body-b64", default="")
    args = parser.parse_args()

    extra: list[tuple[str, str]] = []
    if args.headers_b64:
        raw = base64.b64decode(args.headers_b64).decode()
        for line in raw.splitlines():
            if not line.strip() or ":" not in line:
                continue
            name, value = line.split(":", 1)
            extra.append((name.strip(), value.strip()))
    body = base64.b64decode(args.body_b64) if args.body_b64 else None
    ctype = next((value for name, value in extra if name.lower() == "content-type"), "")
    # Hub raw bodies are stored with LF. Coraza's multipart parser only ends a
    # MIME header on CRLF, so an LF-only body is rejected as 400 before the rule.
    if body is not None and ctype.lower().startswith("multipart/") and b"\r\n" not in body:
        body = body.replace(b"\n", b"\r\n")
    clear = args.clear_ua == "true"
    ua = ""
    for name, value in extra:
        if name.lower() == "user-agent":
            ua = value
    if not clear and not ua:
        ua = "kubewaf"

    try:
        conn = http.client.HTTPConnection(args.connect_host, args.port, timeout=20)
        path = args.path if args.path.startswith("/") else "/" + args.path
        conn.putrequest(args.method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", args.http_host)
        if not clear and ua:
            conn.putheader("User-Agent", ua)
        for name, value in extra:
            if name.lower() in ("host", "user-agent"):
                continue
            conn.putheader(name, value)
        if body is not None and not any(name.lower() == "content-length" for name, _ in extra):
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        status = conn.getresponse().status
        conn.close()
    except OSError:
        status = 0
    print(f"{status:03d}" if status else "000")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("000")
        sys.exit(0)
