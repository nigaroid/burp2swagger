# burp2swagger

Convert a Burp Suite HTTP history export into a **Swagger Editor-ready OpenAPI 3.0.3 YAML** file, grounded strictly in the captured traffic.

It is a single Python file with no required dependencies.

## What it extracts

- **Hosts → `servers`**
- **Paths → path templates.** Numeric IDs, UUIDs and hex IDs, and UPPER_CASE constant segments, become `{params}`. Malformed probe values (for example `%60`) are folded into the matching template.
- **Query parameters, path parameters and notable request headers.** Each one lists the values observed and how often it appeared.
- **Request bodies:**
  - JSON, with an inferred schema and a captured example
  - `multipart/form-data`, with its file and field parts
  - `application/x-www-form-urlencoded`
- **Responses per status code:**
  - JSON schemas inferred from the union of all bodies, with `nullable`, `date-time`/`uuid` formats and observed constants
  - binary downloads
  - Server-Sent Events, with event names and a `data:` schema
- **A shared error envelope.** It is detected automatically and published as `ErrorResponse`, with the observed error codes and messages.
- **Authentication:**
  - Authorization header schemes (Bearer, Basic and others), auth-like cookies and API-key headers, all mapped to `securitySchemes`
  - cookie attributes taken from `Set-Cookie`
- **Pentest-useful notes:**
  - operations that succeeded **without** the auth cookie or header
  - security-header coverage, including report-only CSP
  - rate-limit headers
  - missing CSRF headers on state-changing requests

Anything the traffic cannot prove is labelled `UNKNOWN`. That covers only-null fields, always-empty arrays and bodies that could not be parsed. No endpoints are invented. Properties are never marked `required`, and constants are listed as "Observed values" instead of `enum`.

## Input

Use a Burp **XML items export**. In Burp, go to *Proxy → HTTP history*, select the requests, then right-click → **Save items**. The base64 option can be on or off.
Binary Burp project files are not supported.

## Usage

```bash
python burp2swagger.py export.burp                     # writes export.openapi.yaml
python burp2swagger.py export.burp -o api.yaml
python burp2swagger.py export.burp --prefix /api --host api.example.com
python burp2swagger.py export.burp --auth-cookie session_jwt --no-examples -o - > api.yaml
```

| Option | Purpose |
|---|---|
| `-o, --output` | Output path (`-` writes to stdout). Default: `<input>.openapi.yaml` |
| `--host` | Include only this host. Can be repeated |
| `--prefix` | Include only paths that start with this prefix, e.g. `/api`. Can be repeated |
| `--auth-cookie` | Name of the cookie that carries auth. Default: auto-detected |
| `--title`, `--api-version` | Set `info.title` and `info.version` |
| `--max-props N` | Collapse objects with more than N keys, such as translation maps, into a generic map. Default 80 |
| `--no-examples` | Don't embed captured request bodies as examples |
| `--keep-static` | Keep static assets and HTML pages, which are dropped by default |
| `--keep-options` | Keep CORS preflight `OPTIONS` requests |

Open the result in [Swagger Editor](https://editor.swagger.io/) (*File → Import file*).

## Requirements

- Python 3.8+
- Optional: `pip install pyyaml` for slightly prettier YAML (block-style multiline strings). Without it, the built-in emitter produces equivalent YAML.

## Note on sensitive data

Generated specs can contain captured values: example request bodies, observed IDs and parameter values. Use `--no-examples`, and review the output before sharing it outside the engagement.
