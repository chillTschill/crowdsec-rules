#!/usr/bin/env python3
"""Send one probe and print the HTTP status code.

http.client does not add a User-Agent. curl 8.18 on GitHub runners still
sends User-Agent: curl/<version> when asked to clear it, so the
experimental-no-user-agent rule never matches.
"""

import argparse
import base64
import http.client
import re
import sys


def http_target(path: str) -> str:
    """Percent-encode bytes Envoy's HTTP/1 parser rejects.

    CVE-2023-3519's query contains bytes above 0x7E. Sent raw they are a
    codec error (400) and never reach the WAF. The rule matches METHOD,
    a URI suffix, and ARGS target length, so the decoded argument still
    matches after this encoding.
    """
    raw = path.encode("utf-8", "surrogateescape")
    out = bytearray()
    for byte in raw:
        if 0x21 <= byte <= 0x7E:
            out.append(byte)
        else:
            out.extend(f"%{byte:02X}".encode("ascii"))
    text = out.decode("ascii")
    return text if text.startswith("/") else "/" + text


# Coraza's XML body processor sets AutoClose to the HTML void set, so a
# <param>...</param> payload is a syntax error and rule 200002 answers 400.
_HTML_VOID_END = re.compile(
    br"</(?:basefont|br|area|link|img|param|hr|input|col|frame|isindex|base|meta)\s*>",
    re.IGNORECASE,
)


def xml_content_type(ctype: str, body: bytes) -> str:
    media = ctype.split(";", 1)[0].strip().lower()
    if media in ("application/xml", "text/xml") and _HTML_VOID_END.search(body):
        return "text/plain"
    return ctype


def multipart_body(body: bytes, ctype: str) -> bytes:
    """CRLF line endings, a blank line before part content, and a closing boundary.

    Hub bodies are stored with LF. One Telerik part omits the blank line
    between Content-Type and <DLL_CONTENT>, which Coraza reads as a header.
    CVE-2023-47218 ends on --boundary- instead of --boundary--, so the parser
    hits EOF and rule 200003 answers 400 before the vpatch rule runs.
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
    body = b"\r\n".join(out)
    match = re.search(r'boundary="?([^";\s]+)"?', ctype, re.IGNORECASE)
    if not match:
        return body
    boundary = match.group(1).encode("ascii")
    close = b"--" + boundary + b"--"
    if close in body:
        return body
    prefix = b"--" + boundary
    stripped = body.rstrip(b"\r\n")
    nl = stripped.rfind(b"\r\n")
    last = stripped[nl + 2 :] if nl >= 0 else stripped
    if last.startswith(prefix):
        stripped = stripped[:nl] if nl >= 0 else b""
    return stripped + b"\r\n" + close + b"\r\n"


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
        body = multipart_body(body, ctype)
    clear = args.clear_ua == "true"
    ua = ""
    for name, value in extra:
        if name.lower() == "user-agent":
            ua = value
    if not clear and not ua:
        ua = "kubewaf"

    try:
        conn = http.client.HTTPConnection(args.connect_host, args.port, timeout=20)
        conn.putrequest(args.method, http_target(args.path), skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", args.http_host)
        if not clear and ua:
            conn.putheader("User-Agent", ua)
        # Content-Length in the hub raw is for the stored bytes. Multipart
        # normalization can change the length; a short length desynchronizes
        # the connection and later reads fail.
        # Envoy rejects the whole request (400 http1.unexpected_underscore)
        # when a header name contains "_". CVE-2024-6235 sends
        # NITRO_WEB_APPLICATION; the rule matches User-Name, not that header.
        skip = {"host", "user-agent", "content-length", "transfer-encoding", "connection"}
        for name, value in extra:
            if name.lower() in skip or "_" in name:
                continue
            if name.lower() == "content-type" and body is not None:
                value = xml_content_type(value, body)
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
