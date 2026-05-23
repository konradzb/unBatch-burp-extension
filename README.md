# unBatch

Two tools for testing OData / Dataverse `$batch` HTTP requests with Burp Suite.

`$batch` requests bundle multiple inner HTTP operations inside a
`multipart/mixed` body. Burp Scanner doesn't recurse into the multipart body
by default, so insertion points inside the inner operations are invisible —
no audit check fires against them.

## What's here

| File | Use |
|---|---|
| `unBatch.py` | CLI: split a raw `$batch` request into standalone HTTP requests / curl commands. |
| `burp_batch_unwrapper.py` | Burp Suite Jython extension: in-place Scanner insertion points inside the multipart body + right-click unbatch actions. |
| `raw.txt` | Sample captured `$batch` request (PowerApps / Dataverse). |

---

## 1. CLI script (`unBatch.py`)

```sh
python3 unBatch.py raw.txt              # emit raw HTTP requests
python3 unBatch.py raw.txt --curl       # emit curl commands
cat raw.txt | python3 unBatch.py        # stdin
python3 unBatch.py raw.txt --minimal    # drop X-Ms-*/telemetry headers
python3 unBatch.py raw.txt --base /api/data/v9.0   # override auto-derived base
```

The API base for relative inner-op URLs is derived from the outer request
line (the path before `/$batch`); `--base` overrides it. Carries outer
headers through, refreshes `Request-Id` /
`X-Ms-Client-Request-Id` per operation so retries don't collide, adds
`OData-Version: 4.0` / `OData-MaxVersion: 4.0` if neither side set them.

---

## 2. Burp extension (`burp_batch_unwrapper.py`)

Jython extension with two surfaces.

### Install

1. `Extender → Options → Python Environment` → select
   `jython-standalone-*.jar`.
2. `Extender → Extensions → Add → Extension type: Python` → pick
   `burp_batch_unwrapper.py`.
3. Output tab should show `[+] OData $batch unwrapper loaded`.

### Surface 1 — Active Scan insertion points

When Burp scans a `POST .../$batch` with `Content-Type: multipart/mixed`,
the extension parses the body and exposes insertion points inside each
inner op:

- `op-path: <entity-set>` — the path segment
- `op-param: <name>` — each query-string parameter's value
- `$filter literal: <value>` — each single-quoted literal inside `$filter`

Burp's default insertion points (outer headers, URL folders, etc.) still
fire — ours are additive. The boundary and `Content-Length` are preserved
per payload.

**Use:** right-click the `$batch` request → `Scan` → choose audit config →
Launch. Output tab confirms with `provided N insertion point(s)` plus a
per-IP dump (name, type `0x41`, offsets, base value).

### Surface 2 — Right-click context menu

Right-click any `$batch` request in Proxy / Repeater / Target:

- **Unbatch → send ops to Repeater** — one new Repeater tab per inner op.
  Prompts for a tab name prefix (e.g. `52` → `52-batch-1`, `52-batch-2`).
- **Unbatch → send ops to Active Scanner** — fires each inner op as a
  standalone request to Active Scan ("Approach B").
- **Unbatch → send first op to Intruder** — only the first inner op
  (Intruder accepts one request at a time).

---

## When to use which approach

**Approach A** (in-place insertion points) keeps the batch envelope intact;
Scanner mutates positions inside the multipart body. Required for:
- Multipart parser bugs / request smuggling via boundary
- Outer/inner auth divergence
- Changeset atomicity, Content-ID references between inner ops
- Rate-limit-bypass via batching (GraphQL aliases, JSON-RPC arrays — adapt
  the extension to those formats; same shape)

**Approach B** (un-batch then scan each op standalone) lets Burp's full
default scanner library run unchanged. Best for:
- Standard Dataverse / Web API endpoints (inner ops behave identically
  standalone or batched)
- Lowest-effort, highest-coverage default pass

Recommended workflow for Dataverse: run B first (right-click → "send ops to
Active Scanner") for breadth, then A (right-click → "Scan" on the original
batch) for envelope-class bugs.

## Known limitations

- Repeater tab name can't be derived from the source tab — Extender API
  doesn't expose it. Worked around with a prompt dialog.
- Intruder tab name can't be set via API; double-click the tab to rename.
- Unbatching a changeset to standalone requests breaks `Content-ID`
  cross-references (`$1`-style) between inner ops — each op is sent on its
  own. Use Approach A (in-place insertion points) when a test depends on
  references between ops in the same changeset.
- v1 doesn't enumerate per-field IPs inside `$select` or walk JSON bodies
  of POST/PATCH inner ops. See `CLAUDE.md` for the rationale and easy
  extension points.

## Sample request

`raw.txt` is a captured PowerApps `$batch` (auth redacted) usable as a
fixture while iterating on the extension.
