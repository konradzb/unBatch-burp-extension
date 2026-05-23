"""
burp_batch_unwrapper.py - Burp Suite extension (Jython).

Two surfaces:

  1. IScannerInsertionPointProvider
     When Burp scans a POST .../$batch request with Content-Type:
     multipart/mixed, this provider parses the multipart body and
     exposes insertion points INSIDE each inner operation:
       - inner-op path segment (entity set name)
       - each inner-op query-string param value
       - each $filter string literal (between single quotes)

     Burp's default insertion points still apply to the outer envelope.
     Active Scan now mutates these positions while keeping the batch
     envelope intact, so the application receives a real $batch request.

  2. IContextMenuFactory
     Right-click any $batch request in Proxy/Repeater/Target -> three actions:
       - Unbatch -> send each inner op to Repeater (one tab per op)
       - Unbatch -> send each inner op to Active Scanner
       - Unbatch -> send first inner op to Intruder

Load via Extender -> Extensions -> Add -> Extension type: Python,
file: burp_batch_unwrapper.py (requires Jython standalone JAR).
"""

import re
import traceback
from burp import (
    IBurpExtender,
    IScannerInsertionPointProvider,
    IScannerInsertionPoint,
    IContextMenuFactory,
)
from java.awt.event import ActionListener
from java.util import ArrayList
from javax.swing import JMenuItem, JOptionPane


BATCH_PATH_SUFFIX = "/$batch"
MULTIPART_MIXED = "multipart/mixed"
ENVELOPE_HEADERS = {"host", "content-length", "content-type", "transfer-encoding"}

# Per-IP dump in getInsertionPoints is noisy on busy scans. Keep False for
# production; flip to True when diagnosing missing/mis-offset insertion points.
DEBUG = False


class BurpExtender(IBurpExtender, IScannerInsertionPointProvider, IContextMenuFactory):
    NAME = "OData $batch unwrapper"

    def registerExtenderCallbacks(self, callbacks):
        self._cb = callbacks
        self._h = callbacks.getHelpers()
        callbacks.setExtensionName(self.NAME)
        callbacks.registerScannerInsertionPointProvider(self)
        callbacks.registerContextMenuFactory(self)
        print("[+] %s loaded" % self.NAME)

    # ---------------------------------------------------------------
    # Scanner: provide insertion points inside multipart $batch bodies
    # ---------------------------------------------------------------
    def getInsertionPoints(self, baseRequestResponse):
        req = baseRequestResponse.getRequest()
        info = self._h.analyzeRequest(req)
        if not self._is_batch(info):
            return None
        try:
            ips = self._enumerate(req, info)
            n = len(ips) if ips else 0
            print("[batch-unwrapper] provided %d insertion point(s) for %s"
                  % (n, self._request_path(info)))
            # DEBUG: dump each IP - gated by the module-level DEBUG flag
            if DEBUG:
                for i, ip in enumerate(ips or []):
                    value = ip.getBaseValue()
                    value_preview = value if len(value) <= 60 else value[:57] + "..."
                    print("[batch-unwrapper]   [%d] name=%r type=0x%02x offsets=[%d:%d] base=%r"
                          % (i + 1,
                             ip.getInsertionPointName(),
                             ip.getInsertionPointType() & 0xff,
                             ip._start,
                             ip._end,
                             value_preview))
            return ips
        except Exception as e:
            print("[batch-unwrapper] getInsertionPoints error: %s" % e)
            traceback.print_exc()
            return None

    def _request_path(self, info):
        """Extract path (no query) from the request line.
        Doesn't require an IHttpService, so works with analyzeRequest(byte[])."""
        headers = info.getHeaders()
        if not headers:
            return ""
        parts = headers[0].split(" ", 2)
        if len(parts) < 2:
            return ""
        return parts[1].split("?", 1)[0]

    def _is_batch(self, info):
        if not self._request_path(info).endswith(BATCH_PATH_SUFFIX):
            return False
        for h in info.getHeaders()[1:]:
            hl = h.lower()
            if hl.startswith("content-type:") and MULTIPART_MIXED in hl:
                return True
        return False

    def _get_boundary(self, info):
        for h in info.getHeaders():
            if h.lower().startswith("content-type:"):
                m = re.search(r"boundary=([^;\s]+)", h)
                if m:
                    return m.group(1)
        return None

    def _enumerate(self, req, info):
        boundary = self._get_boundary(info)
        if not boundary:
            return None
        body_off = info.getBodyOffset()
        body_str = self._h.bytesToString(req[body_off:])
        ips = []
        delim = "--" + boundary
        for part_start_in_body, part_text in self._iter_parts(body_str, delim):
            self._enumerate_part(req, body_off, part_start_in_body, part_text, ips)
            # nested changeset support
            inner_boundary = self._inner_boundary(part_text)
            if inner_boundary:
                # find part body start absolute, recurse
                blank = re.search(r"\r?\n\r?\n", part_text)
                if not blank:
                    continue
                inner_body_start = part_start_in_body + blank.end()
                inner_delim = "--" + inner_boundary
                for sub_start, sub_text in self._iter_parts(part_text[blank.end():], inner_delim):
                    self._enumerate_part(req, body_off, inner_body_start + sub_start, sub_text, ips)
        return ips

    # NOTE: the multipart parsing below (boundary splitting, changeset
    # recursion, embedded-op + $filter-literal extraction, URL normalization,
    # ENVELOPE_HEADERS) is intentionally duplicated in unBatch.py - the two run
    # in different interpreters (Jython 2 here vs CPython 3 there) so they
    # can't share a module. Keep them in sync: changes to _iter_parts /
    # _enumerate_part / _one_standalone / _normalize_url here should be mirrored
    # in unBatch.py's split_parts / parse_op / build_standalone / normalize_url.
    def _iter_parts(self, body_str, delim):
        out = []
        idx = 0
        while True:
            d_pos = body_str.find(delim, idx)
            if d_pos < 0:
                break
            next_d = body_str.find(delim, d_pos + len(delim))
            if next_d < 0:
                break
            start = d_pos + len(delim)
            while start < len(body_str) and body_str[start] in "\r\n":
                start += 1
            end = next_d
            while end > start and body_str[end - 1] in "\r\n":
                end -= 1
            out.append((start, body_str[start:end]))
            idx = next_d
        return out

    def _inner_boundary(self, part_text):
        head_m = re.search(r"\r?\n\r?\n", part_text)
        if not head_m:
            return None
        head = part_text[:head_m.start()]
        bm = re.search(r"boundary=([^;\s]+)", head, re.I)
        # only treat as changeset if part header content-type is multipart/mixed
        if bm and MULTIPART_MIXED in head.lower():
            return bm.group(1)
        return None

    def _enumerate_part(self, req, body_off, part_start_in_body, part_text, ips):
        blank = re.search(r"\r?\n\r?\n", part_text)
        if not blank:
            return
        embedded = part_text[blank.end():]
        embedded_offset_in_body = part_start_in_body + blank.end()

        line_m = re.match(r"(GET|POST|PATCH|PUT|DELETE|MERGE)\s+(\S+)\s+HTTP", embedded)
        if not line_m:
            return
        url = line_m.group(2)
        url_start_in_body = embedded_offset_in_body + line_m.start(2)

        # path-only and query-string split
        q_idx = url.find("?")
        path_part = url if q_idx < 0 else url[:q_idx]

        # IP: entity set path
        ips.append(BatchIP(
            self._h, req,
            name="op-path: %s" % path_part,
            start=body_off + url_start_in_body,
            end=body_off + url_start_in_body + len(path_part),
            value=path_part,
        ))

        if q_idx < 0:
            return

        qs = url[q_idx + 1:]
        qs_start_in_body = url_start_in_body + q_idx + 1

        # walk &-separated params
        cursor = 0
        for raw_param in qs.split("&"):
            eq = raw_param.find("=")
            if eq < 0:
                cursor += len(raw_param) + 1
                continue
            name_enc = raw_param[:eq]
            value_enc = raw_param[eq + 1:]
            value_start_in_qs = cursor + eq + 1
            value_end_in_qs = cursor + len(raw_param)
            name = self._safe_decode(name_enc)

            # IP: whole param value
            ips.append(BatchIP(
                self._h, req,
                name="op-param: %s" % name,
                start=body_off + qs_start_in_body + value_start_in_qs,
                end=body_off + qs_start_in_body + value_end_in_qs,
                value=self._safe_decode(value_enc),
            ))

            # IP: each string literal inside $filter
            if name == "$filter":
                for lit_start, lit_end, lit_val in self._filter_literals(value_enc):
                    ips.append(BatchIP(
                        self._h, req,
                        name="$filter literal: %s" % lit_val[:40],
                        start=body_off + qs_start_in_body + value_start_in_qs + lit_start,
                        end=body_off + qs_start_in_body + value_start_in_qs + lit_end,
                        value=lit_val,
                    ))

            cursor += len(raw_param) + 1

    def _filter_literals(self, encoded_value):
        """Yield (start, end, decoded_value) for each single-quoted OData literal.
        Operates on the URL-encoded string so offsets line up. Handles %27 and ' both;
        treats consecutive quotes ('') as an escape inside a literal."""
        results = []
        i = 0
        n = len(encoded_value)
        while i < n:
            qlen = self._quote_len(encoded_value, i)
            if qlen == 0:
                i += 1
                continue
            lit_start = i + qlen
            j = lit_start
            while j < n:
                cl = self._quote_len(encoded_value, j)
                if cl == 0:
                    j += 1
                    continue
                # check for doubled quote (escape)
                nxt = j + cl
                if self._quote_len(encoded_value, nxt) > 0:
                    j = nxt + self._quote_len(encoded_value, nxt)
                    continue
                results.append((lit_start, j, self._safe_decode(encoded_value[lit_start:j])))
                i = j + cl
                break
            else:
                break
        return results

    @staticmethod
    def _quote_len(s, i):
        if s[i:i + 3].lower() == "%27":
            return 3
        if i < len(s) and s[i] == "'":
            return 1
        return 0

    def _safe_decode(self, s):
        try:
            return self._h.urlDecode(s)
        except Exception:
            return s

    # ---------------------------------------------------------------
    # Context menu: unbatch -> Repeater / Scanner / Intruder
    # ---------------------------------------------------------------
    def createMenuItems(self, invocation):
        msgs = invocation.getSelectedMessages() or []
        if not msgs:
            return None
        # Only offer the unbatch actions when at least one selected message is
        # actually a $batch request - otherwise these items just clutter every
        # right-click menu.
        if not any(self._msg_is_batch(m) for m in msgs):
            return None
        menu = ArrayList()
        actions = [
            ("Unbatch -> send ops to Repeater", "repeater"),
            ("Unbatch -> send ops to Active Scanner", "scanner"),
            ("Unbatch -> send first op to Intruder", "intruder"),
        ]
        for label, target in actions:
            item = JMenuItem(label)
            item.addActionListener(_DispatchAction(self, msgs, target))
            menu.add(item)
        return menu

    def _msg_is_batch(self, m):
        req = m.getRequest()
        if req is None:
            return False
        try:
            return self._is_batch(self._h.analyzeRequest(req))
        except Exception:
            return False

    def _dispatch(self, msgs, target):
        print("[batch-unwrapper] dispatch: target=%s, msgs=%d" % (target, len(msgs)))
        prefix = ""
        if target == "repeater":
            resp = JOptionPane.showInputDialog(
                None,
                "Tab name prefix (e.g. '52' produces '52-batch-1'). "
                "Leave blank for default 'batch-op-N'.",
                "Repeater tab prefix",
                JOptionPane.QUESTION_MESSAGE,
            )
            if resp is None:
                return  # user cancelled
            prefix = resp.strip()
        for idx, m in enumerate(msgs):
            try:
                req = m.getRequest()
                if req is None:
                    print("[batch-unwrapper]  msg %d: no request bytes" % idx)
                    continue
                info = self._h.analyzeRequest(req)
                if not self._is_batch(info):
                    print("[batch-unwrapper]  msg %d skipped: not a $batch (path=%s)"
                          % (idx, self._request_path(info)))
                    continue
                # Use the message's IHttpService for authoritative host/port/scheme.
                # analyzeRequest(byte[]) on its own defaults the URL scheme to http://.
                svc = m.getHttpService()
                if svc is not None:
                    host = svc.getHost()
                    port = svc.getPort()
                    https = svc.getProtocol() == "https"
                else:
                    url = info.getUrl()
                    host = url.getHost()
                    https = url.getProtocol() == "https"
                    port = url.getPort()
                    if port < 0:
                        port = 443 if https else 80
                standalone = self._build_standalone(req, info, host, port)
                print("[batch-unwrapper]  msg %d: %s://%s:%d, %d inner op(s)"
                      % (idx, "https" if https else "http", host, port, len(standalone)))
                for i, sa in enumerate(standalone):
                    if prefix:
                        tab = "%s-batch-%d" % (prefix, i + 1)
                    else:
                        tab = "batch-op-%d" % (i + 1)
                    if target == "repeater":
                        self._cb.sendToRepeater(host, port, https, sa, tab)
                    elif target == "scanner":
                        self._cb.doActiveScan(host, port, https, sa)
                    elif target == "intruder":
                        self._cb.sendToIntruder(host, port, https, sa)
                        return
            except Exception as ex:
                print("[batch-unwrapper]  dispatch error msg %d: %s" % (idx, ex))
                traceback.print_exc()

    def _build_standalone(self, req, info, host, port):
        boundary = self._get_boundary(info)
        if not boundary:
            return []
        body_str = self._h.bytesToString(req[info.getBodyOffset():])
        outer = list(info.getHeaders())
        carried = []
        for h in outer[1:]:
            n = h.split(":", 1)[0].strip().lower()
            if n in ENVELOPE_HEADERS:
                continue
            carried.append(h)

        out = []
        for _, part_text in self._iter_parts(body_str, "--" + boundary):
            if self._inner_boundary(part_text):
                # changeset: recurse one level
                blank = re.search(r"\r?\n\r?\n", part_text)
                if not blank:
                    continue
                inner = part_text[blank.end():]
                for _, sp in self._iter_parts(inner, "--" + self._inner_boundary(part_text)):
                    sa = self._one_standalone(sp, info, carried, host, port)
                    if sa is not None:
                        out.append(sa)
            else:
                sa = self._one_standalone(part_text, info, carried, host, port)
                if sa is not None:
                    out.append(sa)
        return out

    def _one_standalone(self, part_text, info, carried_headers, host, port):
        blank = re.search(r"\r?\n\r?\n", part_text)
        if not blank:
            return None
        embedded = part_text[blank.end():]
        line_m = re.match(r"(GET|POST|PATCH|PUT|DELETE|MERGE)\s+(\S+)\s+HTTP", embedded)
        if not line_m:
            return None
        method = line_m.group(1)
        url = line_m.group(2)
        nl = embedded.find("\n", line_m.end())
        if nl < 0:
            return None
        rest = embedded[nl + 1:]
        b2 = re.search(r"\r?\n\r?\n", rest)
        if b2:
            inner_headers_text = rest[:b2.start()]
            inner_body = rest[b2.end():]
        else:
            inner_headers_text = rest
            inner_body = ""
        inner_headers = [ln.strip() for ln in inner_headers_text.split("\n") if ":" in ln]
        inner_names = {h.split(":", 1)[0].strip().lower() for h in inner_headers}

        url = self._normalize_url(url, info)
        port_str = "" if (port < 0 or port in (80, 443)) else ":%d" % port
        lines = ["%s %s HTTP/1.1" % (method, url),
                 "Host: %s%s" % (host, port_str)]
        seen = {"host"} | inner_names
        for h in carried_headers:
            n = h.split(":", 1)[0].strip().lower()
            if n in seen:
                continue
            lines.append(h)
            seen.add(n)
        for ih in inner_headers:
            lines.append(ih)
        if "odata-version" not in seen:
            lines.append("OData-Version: 4.0")
        if "odata-maxversion" not in seen:
            lines.append("OData-MaxVersion: 4.0")

        body_bytes = self._h.stringToBytes(inner_body) if inner_body else None
        return self._h.buildHttpMessage(lines, body_bytes)

    def _normalize_url(self, url, info):
        url = re.sub(r"^https?://[^/]+", "", url)
        if url.startswith("/"):
            return url
        parent = self._request_path(info).rsplit("/", 1)[0]
        return parent + "/" + url


# -------------------------------------------------------------------
# Context-menu action listener
# -------------------------------------------------------------------
class _DispatchAction(ActionListener):
    def __init__(self, owner, msgs, target):
        self._owner = owner
        self._msgs = msgs
        self._target = target

    def actionPerformed(self, event):
        try:
            self._owner._dispatch(self._msgs, self._target)
        except Exception as ex:
            print("[batch-unwrapper] action listener error: %s" % ex)
            traceback.print_exc()


# -------------------------------------------------------------------
# Insertion point implementation
# -------------------------------------------------------------------
class BatchIP(IScannerInsertionPoint):
    """An insertion point identified by absolute byte offsets in the base request.
    The payload is URL-encoded when injected, since every position we expose lives
    in the request URI line."""

    def __init__(self, helpers, base_request, name, start, end, value):
        self._h = helpers
        self._base = base_request
        self._name = name
        self._start = start
        self._end = end
        self._value = value

    def getInsertionPointName(self):
        return str(self._name)

    def getInsertionPointType(self):
        return IScannerInsertionPoint.INS_EXTENSION_PROVIDED

    def getBaseValue(self):
        return str(self._value) if self._value is not None else ""

    def buildRequest(self, payload):
        base_str = self._h.bytesToString(self._base)
        payload_str = self._h.bytesToString(payload)
        payload_str = self._h.urlEncode(payload_str)
        new_str = base_str[:self._start] + payload_str + base_str[self._end:]
        new_req = self._h.stringToBytes(new_str)
        # recompute Content-Length via buildHttpMessage
        info = self._h.analyzeRequest(new_req)
        headers = list(info.getHeaders())
        body = new_req[info.getBodyOffset():]
        return self._h.buildHttpMessage(headers, body)

    def getPayloadOffsets(self, payload):
        # Best-effort: return None and let Burp fall back to grep-based highlighting.
        # Computing exact offsets after Content-Length digit changes is fragile.
        return None
