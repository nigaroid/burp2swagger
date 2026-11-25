#!/usr/bin/env python3
"""
burp2swagger - turn a Burp Suite HTTP history export into a Swagger Editor-ready
OpenAPI 3.0.3 YAML document, grounded strictly in the captured traffic.

Input : Burp "Save items" XML export (Proxy > HTTP history > select > Save items),
        with or without base64-encoded requests/responses. Burp's binary project
        files (.burp project databases) are NOT supported - export items instead.
Output: OpenAPI 3.0.3 YAML.

Only the Python standard library is required. If PyYAML is installed it is used
for nicer output; otherwise a built-in YAML emitter is used.

Usage:
    python burp2swagger.py input.burp -o openapi.yaml
    python burp2swagger.py input.xml --prefix /api --host api.example.com
"""
import argparse
import base64
import collections
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from urllib.parse import parse_qsl, unquote, urlsplit

__version__ = "1.0.0"

STATIC_EXT = re.compile(
    r"\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|html?|txt)$", re.I)
DT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME = re.compile(r"^\d{2}:\d{2}(:\d{2})?$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEXID = re.compile(r"^[0-9a-f]{24,}$", re.I)
CONST = re.compile(r"^[A-Z][A-Z0-9_]{1,40}$")
SAFE_SEG = re.compile(r"^[A-Za-z0-9._~-]*$")
STATUS_TEXT = {
    "100": "Continue", "101": "Switching Protocols", "200": "OK", "201": "Created", "202": "Accepted",
    "204": "No Content", "206": "Partial Content", "301": "Moved Permanently", "302": "Found",
    "304": "Not Modified", "307": "Temporary Redirect", "308": "Permanent Redirect", "400": "Bad Request",
    "401": "Unauthorized", "403": "Forbidden", "404": "Not Found", "405": "Method Not Allowed",
    "409": "Conflict", "413": "Payload Too Large", "415": "Unsupported Media Type",
    "422": "Unprocessable Entity", "429": "Too Many Requests", "500": "Internal Server Error",
    "502": "Bad Gateway", "503": "Service Unavailable", "504": "Gateway Timeout",
}
METHOD_ORDER = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"]
AUTH_COOKIE_HINT = re.compile(r"(jwt|token|session|sess|auth|sid|access)", re.I)
IGNORED_COOKIES = re.compile(r"^(cf_clearance|__cf_bm|_ga.*|_gid|_fbp|ai_.*|__utm.*)$", re.I)


# ----------------------------------------------------------------------------- parsing
def load_burp(path):
    with open(path, "rb") as f:
        head = f.read(64)
    if not head.lstrip().startswith(b"<"):
        sys.exit("error: input is not a Burp XML items export. Binary Burp project files are not supported;\n"
                 "       in Burp use Proxy > HTTP history > select all > right-click > 'Save items'.")
    items = []
    for _, el in ET.iterparse(path, events=("end",)):
        if el.tag != "item":
            continue
        rec = {}
        for t in ("time", "url", "host", "port", "protocol", "method", "path", "status", "mimetype"):
            e = el.find(t)
            rec[t] = (e.text or "") if e is not None else ""
        for t in ("request", "response"):
            e = el.find(t)
            if e is None or e.text is None:
                rec[t] = b""
            elif e.get("base64") == "true":
                rec[t] = base64.b64decode(e.text)
            else:
                rec[t] = e.text.encode("utf-8", "surrogateescape")
        items.append(rec)
        el.clear()
    return items


def split_msg(raw):
    if not raw:
        return [], b""
    head, _, body = raw.partition(b"\r\n\r\n")
    if not _:
        head, _, body = raw.partition(b"\n\n")
    lines = head.decode("latin-1").splitlines()
    hdrs = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs.append((k.strip().lower(), v.strip()))
    return hdrs, body


def hget(hdrs, name):
    return [v for k, v in hdrs if k == name]


def dechunk(hdrs, body):
    if not any("chunked" in v.lower() for v in hget(hdrs, "transfer-encoding")):
        return body
    out, rest = b"", body
    while rest:
        line, _, rest = rest.partition(b"\r\n")
        try:
            n = int(line.split(b";")[0], 16)
        except ValueError:
            return body
        if n == 0:
            break
        out, rest = out + rest[:n], rest[n + 2:]
    return out


def text(b):
    return b.decode("utf-8", "replace")


def cookie_names(hdrs):
    names = set()
    for v in hget(hdrs, "cookie"):
        for p in v.split(";"):
            if "=" in p:
                names.add(p.split("=", 1)[0].strip())
    return names


# ----------------------------------------------------------------------------- path templating
def camel(s):
    w = [x for x in re.split(r"[^A-Za-z0-9]+", s) if x]
    return (w[0].lower() + "".join(x[:1].upper() + x[1:] for x in w[1:])) if w else "param"


def singular(s):
    s = re.sub(r"^by-", "", s)
    if s.endswith("ies"):
        return s[:-3] + "y"
    if s.endswith(("sses", "xes", "ches", "shes")):
        return s[:-2]
    if s.endswith("s") and not s.endswith(("ss", "us", "is")):
        return s[:-1]
    return s


def is_id(seg):
    return seg.isdigit() or bool(UUID.match(seg)) or bool(HEXID.match(seg))


def param_name(prev, kind, used):
    base = camel(singular(prev)) if prev else "param"
    name = base + "Id" if kind == "id" else base
    if name in ("Id", "id", ""):
        name = "id"
    n, i = name, 2
    while n in used:
        n = f"{name}{i}"
        i += 1
    used.add(n)
    return n


def template(path):
    segs = path.split("/")
    out, params, used = [], [], set()
    for k, s in enumerate(segs):
        raw = unquote(s)
        prev = segs[k - 1] if k else ""
        prev_is_literal = k >= 2 and prev and not is_id(prev) and not CONST.match(unquote(prev))
        if k >= 2 and is_id(raw):
            n = param_name(prev, "id", used)
            out.append("{%s}" % n)
            params.append((n, raw))
        elif prev_is_literal and CONST.match(raw):
            n = param_name(prev, "value", used)
            out.append("{%s}" % n)
            params.append((n, raw))
        else:
            out.append(s)
    return "/".join(out), params


def refold_odd_segments(path, templates):
    """Map paths with odd segments (e.g. injection probes) onto an existing template."""
    segs = path.split("/")
    odd = [i for i, s in enumerate(segs) if not SAFE_SEG.match(unquote(s))]
    if not odd:
        return None
    for tpl in templates:
        ts = tpl.split("/")
        if len(ts) != len(segs):
            continue
        params, ok = [], True
        for i, (a, b) in enumerate(zip(segs, ts)):
            if b.startswith("{") and b.endswith("}"):
                params.append((b[1:-1], unquote(a)))
            elif a != b:
                ok = False
                break
        if ok and all(ts[i].startswith("{") for i in odd):
            return tpl, params
    return None


# ----------------------------------------------------------------------------- schema inference
def new_node():
    return {"types": collections.Counter(), "props": {}, "items": None, "strvals": collections.Counter(),
            "strfmts": collections.Counter(), "nonempty": 0}


def feed(node, v):
    if v is None:
        node["types"]["null"] += 1
    elif isinstance(v, bool):
        node["types"]["boolean"] += 1
    elif isinstance(v, int):
        node["types"]["integer"] += 1
    elif isinstance(v, float):
        node["types"]["number"] += 1
    elif isinstance(v, str):
        node["types"]["string"] += 1
        if len(node["strvals"]) < 50:
            node["strvals"][v] += 1
        f = ("date-time" if DT.match(v) else "date" if DATE.match(v) else "time" if TIME.match(v)
             else "uuid" if UUID.match(v) else "plain")
        node["strfmts"][f] += 1
    elif isinstance(v, list):
        node["types"]["array"] += 1
        if v:
            node["nonempty"] += 1
        if node["items"] is None:
            node["items"] = new_node()
        for x in v:
            feed(node["items"], x)
    elif isinstance(v, dict):
        node["types"]["object"] += 1
        for k, x in v.items():
            if k not in node["props"]:
                node["props"][k] = new_node()
            feed(node["props"][k], x)


class Inferer:
    def __init__(self, max_props):
        self.max_props = max_props

    def emit(self, node):
        t = node["types"]
        nn = [x for x in t if x != "null"]
        nullable = t["null"] > 0
        if not nn:
            return {"nullable": True, "description": "UNKNOWN type: only null observed in captured traffic."}
        if set(nn) == {"integer", "number"}:
            nn = ["number"]
        if len(nn) > 1:
            s = {"oneOf": [self.typed(node, x) for x in nn], "description": "Mixed types observed: " + ", ".join(nn)}
        else:
            s = self.typed(node, nn[0])
        if nullable:
            s["nullable"] = True
        return s

    def typed(self, node, ty):
        if ty == "object":
            props = node["props"]
            if len(props) > self.max_props:
                return {"type": "object", "additionalProperties": True,
                        "description": f"Large key/value map ({len(props)} distinct keys observed); per-key schema collapsed."}
            if not props:
                return {"type": "object", "description": "Only empty objects ({}) observed."}
            return {"type": "object", "properties": {k: self.emit(v) for k, v in props.items()}}
        if ty == "array":
            if node["items"] is None or not node["nonempty"]:
                return {"type": "array", "items": {}, "description": "UNKNOWN item type: only empty arrays observed."}
            return {"type": "array", "items": self.emit(node["items"])}
        if ty == "string":
            s = {"type": "string"}
            fm = [f for f in node["strfmts"] if f != "plain"]
            if len(node["strfmts"]) == 1 and fm:
                s["format"] = fm[0]
            vals = list(node["strvals"])
            if 1 <= len(vals) <= 10 and all(CONST.match(v) for v in vals):
                s["description"] = "Observed values: " + ", ".join(sorted(vals))
            return s
        return {"type": ty}

    def infer(self, values):
        n = new_node()
        for v in values:
            feed(n, v)
        return self.emit(n)


# ----------------------------------------------------------------------------- YAML output
def _yaml_scalar(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    return json.dumps(v, ensure_ascii=False)  # JSON strings are valid YAML double-quoted scalars


def _yaml_key(k):
    k = str(k)
    if re.match(r"^[A-Za-z_/$][A-Za-z0-9_./{}$-]*$", k) and k.lower() not in ("true", "false", "null", "yes", "no", "on", "off", "y", "n", "~"):
        return k
    return json.dumps(k, ensure_ascii=False)


def to_yaml(obj, indent=0):
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        if not obj:
            return pad + "{}"
        for k, v in obj.items():
            key = _yaml_key(k)
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{key}:")
                lines.append(to_yaml(v, indent + 1))
            elif isinstance(v, (dict, list)):
                lines.append(f"{pad}{key}: {'{}' if isinstance(v, dict) else '[]'}")
            elif isinstance(v, str) and "\n" in v:
                lines.append(f"{pad}{key}: |-")
                lines.extend(("  " * (indent + 1) + ln) if ln else "" for ln in v.split("\n"))
            else:
                lines.append(f"{pad}{key}: {_yaml_scalar(v)}")
    elif isinstance(obj, list):
        if not obj:
            return pad + "[]"
        for v in obj:
            if isinstance(v, (dict, list)) and v:
                sub = to_yaml(v, indent + 1).split("\n")
                lines.append(f"{pad}- " + sub[0].lstrip())
                lines.extend(sub[1:])
            else:
                lines.append(f"{pad}- " + (_yaml_scalar(v) if not isinstance(v, (dict, list)) else
                                           ("{}" if isinstance(v, dict) else "[]")))
    else:
        return pad + _yaml_scalar(obj)
    return "\n".join(lines)


def dump_yaml(spec):
    try:
        import yaml

        class D(yaml.SafeDumper):
            def ignore_aliases(self, data):
                return True

        def str_rep(dumper, data):
            style = "|" if "\n" in data else None
            return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)

        D.add_representer(str, str_rep)
        return yaml.dump(spec, Dumper=D, sort_keys=False, allow_unicode=True, width=120)
    except ImportError:
        return to_yaml(spec) + "\n"


# ----------------------------------------------------------------------------- spec builder
def pascal(s):
    return "".join(w[:1].upper() + w[1:] for w in re.split(r"[^A-Za-z0-9]+", s) if w)


def opid(method, tpl):
    parts = []
    for s in [s for s in tpl.split("/") if s]:
        parts.append("By" + pascal(s.strip("{}")) if s.startswith("{") else pascal(s))
    return method.lower() + "".join(parts)


def tag_for(tpl, prefix):
    segs = [s for s in tpl[len(prefix):].split("/") if s] if prefix and tpl.startswith(prefix) else \
        [s for s in tpl.split("/") if s]
    segs = [s for s in segs if not re.fullmatch(r"(api|v\d+(\.\d+)*|rest)", s, re.I)] or segs
    return segs[0] if segs and not segs[0].startswith("{") else "root"


def param_schema(vals):
    if vals and all(re.fullmatch(r"-?\d+", v) for v in vals):
        return {"type": "integer"}
    if vals and all(re.fullmatch(r"-?\d+\.\d+", v) or re.fullmatch(r"-?\d+", v) for v in vals):
        return {"type": "number"}
    if vals and all(v in ("true", "false") for v in vals):
        return {"type": "boolean"}
    s = {"type": "string"}
    if vals and all(DT.match(v) for v in vals):
        s["format"] = "date-time"
    elif vals and all(DATE.match(v) for v in vals):
        s["format"] = "date"
    elif vals and all(UUID.match(v) for v in vals):
        s["format"] = "uuid"
    return s


def observed(vals, k=8):
    u = list(dict.fromkeys(vals))
    shown = []
    for v in u[:k]:
        v = v.replace("`", "ˋ")[:50]
        shown.append(f"`{v}`" if v else "`(empty)`")
    return ", ".join(shown) + (f" (+{len(u) - k} more)" if len(u) > k else "")


def is_error_envelope(b, keys):
    return isinstance(b, dict) and keys and keys <= set(b)


def build(items, args):
    inf = Inferer(args.max_props)
    excluded = collections.Counter()
    hosts = collections.Counter()
    records = []
    for it in items:
        sp = urlsplit(it["path"] or "/")
        path = sp.path or "/"
        host = it["host"]
        if args.host and host not in args.host:
            excluded["other hosts (--host filter)"] += 1
            continue
        if args.prefix and not any(path.startswith(p) for p in args.prefix):
            excluded["outside --prefix"] += 1
            continue
        rqh, rqb = split_msg(it["request"])
        rsh, rsb = split_msg(it["response"])
        rsb = dechunk(rsh, rsb)
        rqb = dechunk(rqh, rqb)
        rct = (hget(rsh, "content-type") or [""])[0].split(";")[0].strip().lower()
        if not args.keep_static and (STATIC_EXT.search(path) and "json" not in rct):
            excluded["static assets"] += 1
            continue
        if not args.keep_static and rct == "text/html":
            excluded["HTML pages (non-API)"] += 1
            continue
        if it["method"] == "OPTIONS" and not args.keep_options:
            excluded["CORS preflight (OPTIONS)"] += 1
            continue
        if not it["response"]:
            excluded["no response captured"] += 1
            continue
        hosts[(it["protocol"] or "https", host, it["port"])] += 1
        records.append((it, sp, path, rqh, rqb, rsh, rsb, rct))

    # pass 1: templates
    tpls = {}
    for r in records:
        tpls[r[2]] = template(r[2])
    known = {t for t, _ in tpls.values()}
    for p, (t, pp) in list(tpls.items()):
        if any(not SAFE_SEG.match(unquote(s)) for s in p.split("/")):
            alt = refold_odd_segments(p, known - {t})
            if alt:
                tpls[p] = alt

    ops = collections.OrderedDict()
    for it, sp, path, rqh, rqb, rsh, rsb, rct in records:
        tpl, pparams = tpls[path]
        key = (it["method"], tpl)
        op = ops.setdefault(key, {
            "n": 0, "pp": collections.defaultdict(list), "q": collections.defaultdict(list),
            "qcount": collections.Counter(), "qarr": set(), "reqct": collections.Counter(), "json": [],
            "multipart": [], "form": [], "resp": collections.defaultdict(list),
            "hdrs": collections.defaultdict(set), "cookies": collections.Counter(), "authz": collections.Counter(),
            "noauth": collections.Counter(), "times": [], "rhdrs": collections.defaultdict(set),
            "hosts": collections.Counter()})
        op["n"] += 1
        op["hosts"][it["host"]] += 1
        if it["time"]:
            op["times"].append(it["time"])
        for n, v in pparams:
            op["pp"][n].append(v)
        q = parse_qsl(sp.query, keep_blank_values=True)
        cnt = collections.Counter(k for k, _ in q)
        for k, v in q:
            op["q"][k].append(v)
        for k in cnt:
            op["qcount"][k] += 1
            if cnt[k] > 1:
                op["qarr"].add(k)
        for h in ("last-event-id", "range", "if-none-match", "if-modified-since", "x-requested-with",
                  "x-csrf-token", "x-xsrf-token", "x-api-key", "x-auth-token", "idempotency-key"):
            for v in hget(rqh, h):
                op["hdrs"][h].add(v[:60])
        for v in hget(rqh, "authorization"):
            op["authz"][v.split(" ", 1)[0] if " " in v else "(raw)"] += 1
        ck = cookie_names(rqh)
        for c in ck:
            op["cookies"][c] += 1
        if args.auth_cookie and args.auth_cookie not in ck and not hget(rqh, "authorization"):
            op["noauth"][it["status"]] += 1
        qct = (hget(rqh, "content-type") or [""])[0]
        if rqb:
            base = qct.split(";")[0].strip().lower() or "application/octet-stream"
            op["reqct"][base] += 1
            if "json" in base:
                try:
                    op["json"].append(json.loads(text(rqb)))
                except ValueError:
                    pass
            elif base == "application/x-www-form-urlencoded":
                op["form"].append(parse_qsl(text(rqb), keep_blank_values=True))
            elif base == "multipart/form-data":
                m = re.search(r'boundary="?([^";]+)"?', qct)
                parts = []
                if m:
                    for part in rqb.split(b"--" + m.group(1).encode()):
                        ph, _, pb = part.partition(b"\r\n\r\n")
                        ph = ph.decode("latin-1")
                        nm = re.search(r'name="([^"]*)"', ph)
                        if not nm:
                            continue
                        fn = re.search(r'filename="([^"]*)"', ph)
                        pct = re.search(r"Content-Type:\s*(\S+)", ph, re.I)
                        parts.append((nm.group(1), bool(fn), pct.group(1) if pct else None,
                                      None if fn else text(pb.rstrip(b"\r\n-"))[:100]))
                op["multipart"].append(parts)
        body = None
        if rsb:
            if "json" in rct:
                try:
                    body = json.loads(text(rsb))
                except ValueError:
                    body = "__unparsed__"
            elif rct == "text/event-stream":
                body = text(rsb)
        op["resp"][it["status"] or "default"].append((rct, body, len(rsb)))
        for h in ("set-cookie", "content-disposition", "etag", "content-range", "location", "www-authenticate"):
            for v in hget(rsh, h):
                op["rhdrs"][(it["status"], h)].add(v.split("=", 1)[0] if h == "set-cookie" else v[:80])

    # cookie / auth discovery
    all_cookies = collections.Counter()
    authz = collections.Counter()
    set_cookies = {}
    for op in ops.values():
        all_cookies.update(op["cookies"])
        authz.update(op["authz"])
    for it in items:
        rsh, _ = split_msg(it["response"])
        for v in hget(rsh, "set-cookie"):
            name = v.split("=", 1)[0].strip()
            attrs = "; ".join(a.strip() for a in v.split(";")[1:] if not a.strip().lower().startswith("expires"))
            set_cookies.setdefault(name, attrs)
    auth_cookies = [c for c, _ in all_cookies.most_common()
                    if AUTH_COOKIE_HINT.search(c) and not IGNORED_COOKIES.match(c)]

    components = {"schemas": {}, "securitySchemes": {}}
    by_hash = {}

    def register(name, schema):
        h = hashlib.sha1(json.dumps(schema, sort_keys=True).encode()).hexdigest()
        if h in by_hash:
            return {"$ref": "#/components/schemas/" + by_hash[h]}
        base, i = name, 2
        while name in components["schemas"]:
            name = f"{base}{i}"
            i += 1
        components["schemas"][name] = schema
        by_hash[h] = name
        return {"$ref": "#/components/schemas/" + name}

    # detect a shared error envelope: keys common to all non-2xx JSON object bodies
    err_bodies = [b for op in ops.values() for st, rs in op["resp"].items()
                  if not st.startswith("2") for _, b, _ in rs if isinstance(b, dict)]
    err_keys = set.intersection(*[set(b) for b in err_bodies]) if len(err_bodies) >= 2 else set()
    if len(err_keys) < 2:
        err_keys = set()
    if err_keys:
        errs = [b for op in ops.values() for rs in op["resp"].values() for _, b, _ in rs
                if is_error_envelope(b, err_keys)]
        es = inf.infer(errs)
        code_key = next((k for k in ("errorCode", "code", "error_code") if k in err_keys), None)
        es["description"] = "Common error envelope observed on captured error responses."
        if code_key:
            es["description"] += f" Observed {code_key} values: " + ", ".join(
                sorted({str(b.get(code_key)) for b in errs}))
        components["schemas"]["ErrorResponse"] = es

    # security schemes
    global_sec = {}
    for scheme in authz:
        key = "bearerAuth" if scheme.lower() == "bearer" else "basicAuth" if scheme.lower() == "basic" else "authorizationHeader"
        if key == "bearerAuth":
            components["securitySchemes"][key] = {"type": "http", "scheme": "bearer",
                                                  "description": "Observed `Authorization: Bearer` header."}
        elif key == "basicAuth":
            components["securitySchemes"][key] = {"type": "http", "scheme": "basic",
                                                  "description": "Observed `Authorization: Basic` header."}
        else:
            components["securitySchemes"][key] = {"type": "apiKey", "in": "header", "name": "Authorization",
                                                  "description": f"Observed Authorization scheme `{scheme}`."}
        global_sec[key] = []
    for c in auth_cookies:
        sid = camel(c) + "Cookie"
        d = f"Cookie `{c}` sent on {all_cookies[c]} captured request(s)."
        if c in set_cookies:
            d += f" Set by server with attributes: `{set_cookies[c]}`."
        components["securitySchemes"][sid] = {"type": "apiKey", "in": "cookie", "name": c, "description": d}
        if args.auth_cookie and c == args.auth_cookie or (not args.auth_cookie and all_cookies[c] == max(all_cookies[x] for x in auth_cookies)):
            global_sec[sid] = []
    for h in ("x-api-key", "x-auth-token"):
        if any(h in op["hdrs"] for op in ops.values()):
            sid = camel(h)
            components["securitySchemes"][sid] = {"type": "apiKey", "in": "header", "name": h.title(),
                                                  "description": f"Observed `{h}` request header."}
            global_sec[sid] = []

    # build paths
    paths, tags = {}, collections.Counter()
    hdr_names = {"last-event-id": "Last-Event-ID", "range": "Range", "if-none-match": "If-None-Match",
                 "if-modified-since": "If-Modified-Since", "x-requested-with": "X-Requested-With",
                 "x-csrf-token": "X-CSRF-Token", "x-xsrf-token": "X-XSRF-TOKEN", "idempotency-key": "Idempotency-Key"}
    sort_key = lambda kv: (kv[0][1], METHOD_ORDER.index(kv[0][0]) if kv[0][0] in METHOD_ORDER else 99)
    for (method, tpl), op in sorted(ops.items(), key=sort_key):
        oid = opid(method, tpl)
        tag = tag_for(tpl, args.prefix[0] if args.prefix and len(args.prefix) == 1 else "")
        tags[tag] += 1
        o = {"tags": [tag], "operationId": oid}
        notes = [f"Observed {op['n']} time(s)" + (f" ({min(op['times'])} - {max(op['times'])})." if op["times"] else ".")]
        notes.append("Status codes observed: " + ", ".join(
            f"{k}x{len(v)}" for k, v in sorted(op["resp"].items())) + ".")
        if len(hosts) > 1:
            notes.append("Hosts: " + ", ".join(f"`{h}`" for h in op["hosts"]) + ".")
        if op["noauth"]:
            ok = any(k[:1] in "23" for k in op["noauth"])
            notes.append(f"Requests WITHOUT `{args.auth_cookie}`/Authorization: " +
                         ", ".join(f"{k}x{v}" for k, v in sorted(op["noauth"].items())) + "." +
                         (" WARNING: success responses were returned without credentials - verify that "
                          "authentication is enforced." if ok else ""))
        if op["cookies"]:
            notes.append("Cookies sent: " + ", ".join(f"`{c}`x{n}" for c, n in op["cookies"].most_common()) + ".")
        if op["authz"]:
            notes.append("Authorization schemes sent: " + ", ".join(f"`{c}`x{n}" for c, n in op["authz"].items()) + ".")

        params = []
        for n, vals in op["pp"].items():
            clean = [v for v in vals if SAFE_SEG.match(v)]
            sch = param_schema(clean or vals)
            d = "Observed: " + observed(vals)
            if len(clean) != len(vals):
                d += ". Includes non-standard probe value(s) - see responses for how the server handled them."
            params.append({"name": n, "in": "path", "required": True, "description": d, "schema": sch})
        for n, vals in op["q"].items():
            sch = param_schema(vals)
            if n in op["qarr"]:
                sch = {"type": "array", "items": sch}
            p = {"name": n, "in": "query", "required": False,
                 "description": f"Present in {op['qcount'][n]}/{op['n']} captured requests. Observed: {observed(vals)}",
                 "schema": sch}
            if n in op["qarr"]:
                p["style"], p["explode"] = "form", True
            params.append(p)
        for h, vals in op["hdrs"].items():
            if h in ("x-api-key", "x-auth-token"):
                continue
            params.append({"name": hdr_names[h], "in": "header", "required": False,
                           "description": "Observed: " + observed(sorted(vals), 3), "schema": {"type": "string"}})
        if params:
            o["parameters"] = params

        if op["reqct"]:
            content = {}
            for ct in op["reqct"]:
                if "json" in ct and op["json"]:
                    c = {"schema": register(pascal(oid) + "Request", inf.infer(op["json"]))}
                    if not args.no_examples:
                        c["example"] = op["json"][0]
                    content[ct] = c
                elif ct == "multipart/form-data" and op["multipart"]:
                    fields = collections.OrderedDict()
                    for parts in op["multipart"]:
                        cnt = collections.Counter(p[0] for p in parts)
                        for name, isfile, pct, val in parts:
                            f = fields.setdefault(name, {"file": isfile, "cts": set(), "multi": False, "vals": []})
                            if pct:
                                f["cts"].add(pct)
                            if cnt[name] > 1:
                                f["multi"] = True
                            if val is not None:
                                f["vals"].append(val)
                    props = {}
                    for name, f in fields.items():
                        if f["file"]:
                            s = {"type": "string", "format": "binary"}
                            if f["multi"]:
                                s = {"type": "array", "items": s}
                            s["description"] = ("File part. Observed part Content-Type(s): " +
                                                (", ".join(sorted(f["cts"])) or "(none)") + "." +
                                                ("" if f["multi"] else " Only one part per request observed."))
                        else:
                            s = dict(param_schema(f["vals"]))
                            s["description"] = "Observed: " + observed(f["vals"])
                        props[name] = s
                    content[ct] = {"schema": {"type": "object", "properties": props}}
                elif ct == "application/x-www-form-urlencoded" and op["form"]:
                    vals = collections.defaultdict(list)
                    for form in op["form"]:
                        for k, v in form:
                            vals[k].append(v)
                    props = {}
                    for k, v in vals.items():
                        s = dict(param_schema(v))
                        s["description"] = "Observed: " + observed(v)
                        props[k] = s
                    content[ct] = {"schema": {"type": "object", "properties": props}}
                else:
                    content[ct] = {"schema": {"description": "UNKNOWN: body captured but not parsed."}}
            o["requestBody"] = {"required": True, "content": content}

        resps = {}
        for st in sorted(op["resp"]):
            rs = op["resp"][st]
            r = {"description": STATUS_TEXT.get(st, "Observed status")}
            cts = collections.defaultdict(list)
            empty = 0
            for ct, body, ln in rs:
                if ln == 0:
                    empty += 1
                else:
                    cts[ct or "application/octet-stream"].append(body)
            content = {}
            for ct, bodies in cts.items():
                if "json" in ct:
                    parsed = [b for b in bodies if b not in (None, "__unparsed__")]
                    if parsed and err_keys and all(is_error_envelope(b, err_keys) for b in parsed):
                        content[ct] = {"schema": {"$ref": "#/components/schemas/ErrorResponse"}}
                        msgs = sorted({str(b.get("message")) for b in parsed if b.get("message")})
                        codes = sorted({str(b.get(k)) for b in parsed for k in ("errorCode", "code") if b.get(k)})
                        if codes:
                            r["description"] += " - codes: " + ", ".join(f"`{c}`" for c in codes)
                        if msgs:
                            r["description"] += " - messages: " + "; ".join(f'"{m[:80]}"' for m in msgs[:3])
                    elif parsed:
                        suffix = "Response" + ("" if st.startswith("2") else st)
                        content[ct] = {"schema": register(pascal(oid) + suffix, inf.infer(parsed))}
                    else:
                        content[ct] = {"schema": {"description": "UNKNOWN: JSON body could not be parsed."}}
                elif ct == "text/event-stream":
                    events, datas = collections.Counter(), []
                    for b in bodies:
                        for blk in re.split(r"\r?\n\r?\n+", b or ""):
                            ev = re.search(r"^event:\s?(.*)$", blk, re.M)
                            da = re.search(r"^data:\s?(.*)$", blk, re.M)
                            if ev:
                                events[ev.group(1).strip()] += 1
                            if da:
                                try:
                                    datas.append(json.loads(da.group(1)))
                                except ValueError:
                                    pass
                    d = "Server-Sent Events stream."
                    if events:
                        d += " Event names observed: " + ", ".join(f"`{e}`x{c}" for e, c in events.most_common()) + "."
                    if datas:
                        ref = register(pascal(oid) + "EventData", inf.infer(datas))
                        d += f" Each `data:` line carries JSON matching `{ref['$ref']}`."
                    content[ct] = {"schema": {"type": "string", "description": d}}
                elif ct.startswith("text/") or ct in ("application/xml",):
                    content[ct] = {"schema": {"type": "string"}}
                else:
                    content[ct] = {"schema": {"type": "string", "format": "binary"}}
            if content:
                r["content"] = content
                if empty:
                    r["description"] += f" ({empty} of {len(rs)} captured responses had an empty body)"
            elif empty:
                r["description"] += " (empty body)"
            hdrs = {}
            for (s2, h), vals in op["rhdrs"].items():
                if s2 != st:
                    continue
                if h == "set-cookie":
                    hdrs["Set-Cookie"] = {"description": "Cookies set: " + ", ".join(f"`{v}`" for v in sorted(vals)),
                                          "schema": {"type": "string"}}
                else:
                    hn = "-".join(w.capitalize() for w in h.split("-")).replace("Etag", "ETag").replace("Www", "WWW")
                    hdrs[hn] = {"description": "Observed: " + observed(sorted(vals), 3), "schema": {"type": "string"}}
            if hdrs:
                r["headers"] = hdrs
            resps[st] = r
        o["responses"] = resps
        o["description"] = "\n\n".join(notes)
        o["x-burp-sample-count"] = op["n"]
        paths.setdefault(tpl, {})[method.lower()] = o

    # transport-wide observations
    resp_hdr_presence = collections.Counter()
    sample = {}
    for it, *_ in records:
        rsh, _ = split_msg(it["response"])
        for k, v in rsh:
            resp_hdr_presence[k] += 1
            sample.setdefault(k, v)
    n_rec = len(records) or 1
    sec_headers = ["strict-transport-security", "content-security-policy", "content-security-policy-report-only",
                   "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy",
                   "x-xss-protection", "access-control-allow-origin", "access-control-allow-credentials"]
    sec_lines = [f"- `{h}`: present on {resp_hdr_presence[h]}/{n_rec} responses (e.g. `{sample[h][:90]}`)"
                 for h in sec_headers if resp_hdr_presence[h]]
    missing = [h for h in ("strict-transport-security", "content-security-policy", "x-frame-options",
                           "x-content-type-options") if not resp_hdr_presence[h]]
    rl = [h for h in resp_hdr_presence if "ratelimit" in h]
    n_ops = sum(len(v) for v in paths.values())
    state_changing = sum(op["n"] for (m, _), op in ops.items() if m in ("POST", "PUT", "PATCH", "DELETE"))
    csrf_seen = any(h in op["hdrs"] for op in ops.values() for h in ("x-csrf-token", "x-xsrf-token"))

    desc = [
        f"Generated by burp2swagger {__version__} from a Burp Suite HTTP history export "
        f"(`{args.input_name}`, {len(items)} items). Every path, method, parameter, status code and schema was "
        "observed in captured traffic; nothing was added from documentation or guesswork.",
        f"**Coverage:** {len(paths)} path templates / {n_ops} operations from {len(records)} requests."
        + (" Excluded: " + "; ".join(f"{k}: {v}" for k, v in excluded.items()) + "." if excluded else ""),
        "**How to read this spec**\n"
        "- Path parameters were templated only where URLs contained numeric/UUID/hex IDs or UPPER_CASE constant "
        "segments; observed values are listed per parameter.\n"
        "- Schemas are the union of all captured bodies per operation. Properties are not marked `required`, "
        "because a capture cannot prove which fields are mandatory.\n"
        "- `nullable: true` means null was observed. `UNKNOWN type` = only null observed; `UNKNOWN item type` = only "
        "empty arrays observed.\n"
        "- `Observed values` lists constants seen; they are not declared as `enum` because the full set is unknown.\n"
        "- Only status codes actually captured are documented per operation.",
    ]
    sec = ["**Security / transport observations**"]
    if auth_cookies:
        sec.append("- Auth-like cookies: " + ", ".join(f"`{c}`" for c in auth_cookies) + ".")
    if authz:
        sec.append("- Authorization header schemes: " + ", ".join(f"`{k}`" for k in authz) + ".")
    if not auth_cookies and not authz:
        sec.append("- UNKNOWN authentication: no Authorization header or auth-like cookie observed.")
    if rl:
        sec.append("- Rate-limit headers: " + ", ".join(f"`{h}`" for h in rl) + ".")
    sec.extend(sec_lines)
    if missing:
        sec.append("- Not observed on any response: " + ", ".join(f"`{h}`" for h in missing) + ".")
    if state_changing and not csrf_seen:
        sec.append(f"- No CSRF token header observed on {state_changing} state-changing request(s).")
    desc.append("\n".join(sec))

    servers = [{"url": f"{p}://{h}" + ("" if (p, str(port)) in (("https", "443"), ("http", "80")) else f":{port}"),
                "description": f"Observed host ({c} requests)"} for (p, h, port), c in hosts.most_common()]
    spec = {
        "openapi": "3.0.3",
        "info": {"title": args.title or (f"{hosts.most_common(1)[0][0][1]} - API observed in Burp session"
                                         if hosts else "API observed in Burp session"),
                 "version": args.api_version, "description": "\n\n".join(desc)},
        "servers": servers or [{"url": "/"}],
    }
    if global_sec:
        spec["security"] = [global_sec]
    spec["tags"] = [{"name": t, "description": f"{c} operation(s) observed"} for t, c in sorted(tags.items())]
    spec["paths"] = paths
    if not components["securitySchemes"]:
        del components["securitySchemes"]
    spec["components"] = components
    stats = {"items": len(items), "requests": len(records), "paths": len(paths), "operations": n_ops,
             "schemas": len(components["schemas"]), "excluded": dict(excluded)}
    return spec, stats


def main(argv=None):
    ap = argparse.ArgumentParser(description="Convert a Burp Suite XML items export into an OpenAPI 3.0.3 YAML file.")
    ap.add_argument("input", help="Burp XML export (.burp/.xml from 'Save items')")
    ap.add_argument("-o", "--output", help="output YAML path (default: <input>.openapi.yaml, '-' for stdout)")
    ap.add_argument("--host", action="append", help="only include this host (repeatable)")
    ap.add_argument("--prefix", action="append", help="only include paths starting with this prefix, e.g. /api (repeatable)")
    ap.add_argument("--auth-cookie", help="cookie name that carries authentication; flags operations reached without it")
    ap.add_argument("--title", help="info.title override")
    ap.add_argument("--api-version", default="observed", help="info.version (default: observed)")
    ap.add_argument("--max-props", type=int, default=80, help="collapse objects with more keys than this (default 80)")
    ap.add_argument("--no-examples", action="store_true", help="do not embed captured request bodies as examples")
    ap.add_argument("--keep-static", action="store_true", help="keep static assets and HTML pages")
    ap.add_argument("--keep-options", action="store_true", help="keep OPTIONS (CORS preflight) requests")
    ap.add_argument("--version", action="version", version=f"burp2swagger {__version__}")
    args = ap.parse_args(argv)
    args.input_name = re.split(r"[\\/]", args.input)[-1]

    items = load_burp(args.input)
    if not items:
        sys.exit("error: no <item> elements found in the export.")
    if not args.auth_cookie:
        # auto-detect: the auth-like cookie most often present
        cnt = collections.Counter()
        for it in items:
            rqh, _ = split_msg(it["request"])
            for c in cookie_names(rqh):
                if AUTH_COOKIE_HINT.search(c) and not IGNORED_COOKIES.match(c):
                    cnt[c] += 1
        jwt = [c for c in cnt if "jwt" in c.lower() or "access" in c.lower()]
        args.auth_cookie = (jwt[0] if jwt else (cnt.most_common(1)[0][0] if cnt else None))
    spec, stats = build(items, args)
    out = dump_yaml(spec)
    dest = args.output or re.sub(r"\.(burp|xml)$", "", args.input, flags=re.I) + ".openapi.yaml"
    if dest == "-":
        sys.stdout.write(out)
    else:
        with open(dest, "w", encoding="utf-8", newline="\n") as f:
            f.write(out)
        print(f"wrote {dest}", file=sys.stderr)
    print("stats: " + json.dumps(stats), file=sys.stderr)


if __name__ == "__main__":
    main()
