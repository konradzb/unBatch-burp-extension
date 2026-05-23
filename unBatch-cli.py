#!/usr/bin/env python3
"""
unbatch.py - split a Dataverse / OData $batch request into standalone HTTP requests.

Usage:
    python3 unbatch.py raw_batch.txt
    cat raw_batch.txt | python3 unbatch.py
    python3 unbatch.py raw_batch.txt --curl          # emit curl commands instead
    python3 unbatch.py raw_batch.txt --base /api/data/v9.0
    python3 unbatch.py raw_batch.txt --minimal       # drop X-Ms-*/telemetry headers

Input: a full raw HTTP request (outer headers + multipart/mixed body), e.g.
saved from Burp (right-click > Copy to file) or pasted from Repeater.
Output: each inner operation as a complete standalone request, ready to paste
into Burp Repeater/Scanner/Intruder where insertion points are detected normally.

Outer request headers (auth, X-Ms-*, Origin, User-Agent, Cookie, ...) are
carried over to each standalone request. Headers tied to the batch envelope
(Content-Type: multipart/mixed, Content-Length, Host) are stripped and
recomputed. OData-Version / OData-MaxVersion default to 4.0 if missing.
"""
import sys
import re
import uuid
import argparse


# Outer headers that belong to the batch envelope and must NOT be copied
# verbatim to standalone requests.
ENVELOPE_HEADERS = {
    "host",
    "content-length",
    "content-type",         # the multipart/mixed one - inner part sets its own
    "transfer-encoding",
}

# Per-request tracking headers we want to refresh so retries don't collide.
PER_REQUEST_ID_HEADERS = {
    "request-id",
    "x-ms-client-request-id",
}


def parse_outer(raw):
    raw = raw.replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    request_line = lines[0]
    headers = []  # preserve order: list of (name, value)
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
    return request_line, headers, body


def header_get(headers, name):
    name = name.lower()
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


def get_boundary(headers):
    ct = header_get(headers, "content-type") or ""
    m = re.search(r'boundary=([^;\s]+)', ct)
    return m.group(1) if m else None


# NOTE: this multipart parsing (split_parts / extract_inner / parse_op /
# normalize_url / merged_headers / ENVELOPE_HEADERS) is intentionally
# duplicated in burp_batch_unwrapper.py - the two run in different interpreters
# (CPython 3 here vs Jython 2 there) so they can't share a module. Keep them in
# sync: mirror changes here into that file's _iter_parts / _enumerate_part /
# _one_standalone / _normalize_url.
def split_parts(body, boundary):
    if not boundary:
        return [body]
    delim = "--" + boundary
    out = []
    for c in body.split(delim):
        c = c.strip("\r\n")
        if not c or c == "--":
            continue
        out.append(c)
    return out


def extract_inner(part):
    """A part may itself be a changeset (nested multipart/mixed) or a single op."""
    head = part.replace("\r\n", "\n").split("\n\n", 1)[0]
    m = re.search(r'boundary=([^;\s]+)', head)
    if m:
        return ("changeset", m.group(1))
    return ("single", None)


def parse_op(part):
    """Extract the embedded HTTP request (method line + headers + body) from a part."""
    part = part.replace("\r\n", "\n")
    _, _, embedded = part.partition("\n\n")          # skip the part's own MIME headers
    embedded = embedded.strip("\n")
    if not embedded:
        return None
    elines = embedded.split("\n")
    req_line = elines[0].strip()
    m = re.match(r'(GET|POST|PATCH|PUT|DELETE|MERGE)\s+(\S+)\s+HTTP', req_line)
    if not m:
        return None
    method, url = m.group(1), m.group(2)
    rest = "\n".join(elines[1:])
    ihead, _, ibody = rest.partition("\n\n")
    inner_headers = []
    for ln in ihead.split("\n"):
        if ":" in ln:
            k, v = ln.split(":", 1)
            inner_headers.append((k.strip(), v.strip()))
    return method, url, inner_headers, ibody.strip("\n")


def normalize_url(url, base):
    if url.startswith("http"):
        url = re.sub(r'^https?://[^/]+', '', url)
    if not url.startswith("/"):
        url = base.rstrip("/") + "/" + url
    return url


def merged_headers(outer, inner, minimal=False):
    """
    Merge outer (envelope) headers with inner (per-op) headers.
    - Drop envelope-only headers from outer.
    - Inner headers override outer with the same name (case-insensitive).
    - Optionally strip X-Ms-* and other telemetry headers when --minimal.
    - Refresh per-request IDs so retries don't collide.
    - Default OData-Version / OData-MaxVersion to 4.0 if neither side set them.
    """
    inner_names = {k.lower() for k, _ in inner}
    result = []
    seen = set()

    for k, v in outer:
        lk = k.lower()
        if lk in ENVELOPE_HEADERS:
            continue
        if lk in inner_names:
            continue  # inner wins, added below
        if minimal and (lk.startswith("x-ms-") or lk in {"request-id", "client-session-id", "priority"}):
            continue
        if lk in PER_REQUEST_ID_HEADERS:
            v = str(uuid.uuid4())
        result.append((k, v))
        seen.add(lk)

    for k, v in inner:
        lk = k.lower()
        if lk in {"host", "content-length"}:
            continue
        result.append((k, v))
        seen.add(lk)

    if "odata-version" not in seen:
        result.append(("OData-Version", "4.0"))
    if "odata-maxversion" not in seen:
        result.append(("OData-MaxVersion", "4.0"))

    return result


def build_standalone(method, url, headers, body, host, base):
    url = normalize_url(url, base)
    out = [f"{method} {url} HTTP/2", f"Host: {host}"]
    for k, v in headers:
        out.append(f"{k}: {v}")
    if body:
        # Content-Length is a byte count, not a character count - inner POST/
        # PATCH bodies with non-ASCII content (accented names, etc.) would
        # otherwise get a short length and produce a malformed request.
        out.append(f"Content-Length: {len(body.encode('utf-8'))}")
        out.append("")
        out.append(body)
    else:
        out.append("")
        out.append("")
    return "\n".join(out)


def to_curl(method, url, headers, body, host, base):
    url = normalize_url(url, base)
    full = f"https://{host}{url}"
    parts = [f"curl -k -X {method} '{full}'"]
    for k, v in headers:
        parts.append(f"  -H '{k}: {v}'")
    if body:
        b = body.replace("'", "'\\''")
        parts.append(f"  --data '{b}'")
    return " \\\n".join(parts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?", help="raw batch request file (default: stdin)")
    ap.add_argument("--curl", action="store_true", help="emit curl commands")
    ap.add_argument("--base", default=None,
                    help="API base path to prepend to relative inner-op URLs "
                         "(default: derived from the outer request line, e.g. "
                         "'/api/data/v9.0' from '.../api/data/v9.0/$batch')")
    ap.add_argument("--minimal", action="store_true",
                    help="drop X-Ms-* / telemetry headers from carried-over outer headers")
    args = ap.parse_args()

    raw = open(args.file).read() if args.file else sys.stdin.read()
    request_line, outer_headers, body = parse_outer(raw)
    host = header_get(outer_headers, "Host") or "TARGET_HOST"
    boundary = get_boundary(outer_headers)
    if not boundary:
        sys.exit("No multipart boundary found in outer Content-Type header.")

    # Default the API base to the parent of the outer request path (strip the
    # trailing /$batch), so captures on any Web API version work without
    # passing --base explicitly. --base still overrides.
    base = args.base
    if base is None:
        outer_parts = request_line.split()
        outer_path = outer_parts[1].split("?", 1)[0] if len(outer_parts) > 1 else ""
        base = outer_path.rsplit("/", 1)[0] or "/api/data/v9.0"

    n = 0
    for part in split_parts(body, boundary):
        kind, inner_boundary = extract_inner(part)
        subparts = split_parts(part, inner_boundary) if kind == "changeset" else [part]
        for sp in subparts:
            op = parse_op(sp)
            if not op:
                continue
            method, url, inner_headers, ibody = op
            n += 1
            label = url.split("?")[0]
            headers = merged_headers(outer_headers, inner_headers, minimal=args.minimal)
            print(f"\n{'='*72}\n# operation {n}: {method} {label}\n{'='*72}")
            print(to_curl(method, url, headers, ibody, host, base) if args.curl
                  else build_standalone(method, url, headers, ibody, host, base))
    if n == 0:
        sys.exit("No operations parsed - is the input a full raw batch request?")


if __name__ == "__main__":
    main()
