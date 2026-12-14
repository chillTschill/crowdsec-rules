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


class RawHTTPConnection(http.client.HTTPConnection):
    """Send the request line as raw bytes.

    HTTPConnection encodes the request line as ASCII. One hub probe
    (CVE-2023-3519) puts non-ASCII bytes in the query string, and that
    encode raises before anything is sent.
    """

    def _encode_request(self, request: str) -> bytes:
        return request.encode("latin-1")


def multipart_body(body: bytes) -> bytes:
    """CRLF line endings, and a blank line before part content.

    Hub bodies are stored with LF. One Telerik part also omits the blank line
    between Content-Type and <DLL_CONTENT>, which Coraza reads as a header and
    answers 400 before the vpatch rule runs.
    """
    if b"\r\n" not in body:
        body = body.replace(b"\n", b"\r\n")
    lines = body.split(b"\r\n")
    out: list[bytes] = []
    for line in lines:
        if (
            out
            and b":" in out[-1]
            and line
            and b":" not in line
            and not line.startswith(b"--")
        ):
            out.append(b"")
        out.append(line)
    return b"\r\n".join(out)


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
    if body is not None and ctype.lower().startswith("multipart/"):
        body = multipart_body(body)
    clear = args.clear_ua == "true"
    ua = ""
    for name, value in extra:
        if name.lower() == "user-agent":
            ua = value
    if not clear and not ua:
        ua = "kubewaf"

    try:
        conn = RawHTTPConnection(args.connect_host, args.port, timeout=20)
        # argv keeps non-UTF-8 bytes as surrogates. latin-1 on the request
        # line puts those same bytes on the wire.
        path = args.path.encode("utf-8", "surrogateescape").decode("latin-1")
        if not path.startswith("/"):
            path = "/" + path
        conn.putrequest(args.method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", args.http_host)
        if not clear and ua:
            conn.putheader("User-Agent", ua)
        # Content-Length in the hub raw is for the stored bytes. Multipart
        # normalization can change the length; a short length desynchronizes
        # the connection and later reads fail.
        skip = {"host", "user-agent", "content-length", "transfer-encoding", "connection"}
        for name, value in extra:
            if name.lower() in skip:
                continue
            conn.putheader(name, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        status = conn.getresponse().status
        conn.close()
    except OSError as exc:
        print(f"probe: {type(exc).__name__}: {exc}", file=sys.stderr)
        status = 0
    print(f"{status:03d}" if status else "000")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"probe: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("000")
        sys.exit(0)
