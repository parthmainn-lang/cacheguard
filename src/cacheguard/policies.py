"""Only retain closed-vocabulary policy evidence. Never retain capture text."""
import json
import re
from pathlib import Path

DIRECTIVES = {"private", "public", "no-store", "no-cache", "must-revalidate", "immutable", "proxy-revalidate", "must-understand", "no-transform"}
POLICIES = {
    "conflict": ("High", "Conflicting sharing directives",
                 "Choose one sharing policy. For sensitive responses use private, no-store."),
    "cookie": ("Medium", "Shared caching alongside Set-Cookie",
               "Confirm the representation is identical for all users. Separate personalized data and disable its storage."),
    "unspecified": ("Info", "No explicit Cache-Control policy",
                    "Document whether storage is intended and set explicit response directives."),
    "unknown": ("Info", "Unrecognized directive",
                "This may be a valid extension. Check its meaning in the original response and cache configuration."),
    "malformed": ("Info", "Malformed cache directive",
                  "Check the original Cache-Control header for invalid syntax or values."),
    "override": ("Info", "Cache-specific policy present",
                 "Review CDN-Cache-Control or Surrogate-Control in the original capture and compare it with the actual cache configuration."),
}
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+")
DIRECTIVE = re.compile(r'\s*(' + TOKEN.pattern + r')(?:\s*=\s*("(?:[^"\\]|\\.)*"|' + TOKEN.pattern + r'))?\s*(?:,|$)')


def redact(headers):
    flags = set()
    for item in headers:
        name, value = item["name"].strip().lower(), item["value"]
        if not isinstance(value, str):
            raise ValueError
        if name == "set-cookie":
            flags.add("set-cookie")
        if name in {"cdn-cache-control", "surrogate-control"}:
            flags.add("cache-specific-policy")
        if name != "cache-control":
            continue
        flags.add("cache-control")
        value = value.lower().strip()
        pos = 0
        if not value:
            flags.add("malformed")
        while pos < len(value):
            match = DIRECTIVE.match(value, pos)
            if not match:
                flags.add("malformed")
                break
            pos = match.end()
            key, arg = match.groups()
            if key in DIRECTIVES and arg is None:
                flags.add(key)
            elif key in {"max-age", "s-maxage", "stale-while-revalidate", "stale-if-error"} and arg and re.fullmatch("[0-9]+", arg):
                flags.add(key if arg.strip("0") else key + "=0")
            elif key in DIRECTIVES or key in {"max-age", "s-maxage", "stale-while-revalidate", "stale-if-error"}:
                flags.add("malformed")
            else:
                flags.add("unknown")
    return sorted(flags)


def parse_capture(path: Path):
    if not path.is_file():
        raise ValueError("Provide a regular local file.")
    with path.open("rb") as handle:
        raw = handle.read(16_777_217)
    if len(raw) > 16_777_216:
        raise ValueError("Capture exceeds 16 MiB. Split it into smaller files.")
    try:
        text = raw.decode("utf-8-sig")
        if path.suffix.lower() in {".har", ".json"}:
            entries = json.loads(text)["log"]["entries"]
            if not isinstance(entries, list) or not 1 <= len(entries) <= 10000:
                raise ValueError
            result = []
            metadata = []
            for entry in entries:
                headers = entry["response"]["headers"]
                if not isinstance(headers, list):
                    raise ValueError
                result.append(redact(headers))
                status = entry["response"].get("status")
                status = status if type(status) is int and 100 <= status <= 599 else None
                mime = entry["response"].get("content", {}).get("mimeType", "")
                mime = mime.split(";", 1)[0].strip().lower() if isinstance(mime, str) else ""
                # Restrict stored metadata to a small known vocabulary.
                mime = mime if mime in {"text/html", "text/css", "application/javascript", "text/javascript", "application/json", "image/png", "image/jpeg", "image/svg+xml", "font/woff2"} else "other" if mime else ""
                metadata.append({"status": status, "content_type": mime})
            return result, metadata, True
        lines = text.strip().splitlines()
        if lines and "://" in lines[0].split(" ", 1)[0]:
            raise ValueError
        if lines and lines[0].startswith("HTTP/"):
            lines.pop(0)
        headers = []
        for line in lines:
            if not line.strip():
                break
            key, sep, val = line.partition(":")
            if not sep or not TOKEN.fullmatch(key.lower()):
                raise ValueError
            headers.append({"name": key, "value": val})
        if headers:
            return [redact(headers)], [{}], False
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        pass
    raise ValueError("Expected UTF-8 .har/.json with response headers or one HTTP response header block.")


def parse(path: Path):
    return parse_capture(path)[0]


def review(records):
    findings = []
    for index, record in enumerate(records, 1):
        flags = set(record)
        shared = bool(flags & {"public", "s-maxage"})
        checks = {
            "conflict": "public" in flags and "private" in flags,
            "cookie": shared and "set-cookie" in flags and not flags & {"private", "no-store"},
            "unspecified": "cache-control" not in flags,
            "unknown": "unknown" in flags,
            "malformed": "malformed" in flags,
            "override": "cache-specific-policy" in flags,
        }
        for code, triggered in checks.items():
            if triggered:
                severity, title, advice = POLICIES[code]
                findings.append(dict(entry=index, code=code, severity=severity,
                                     title=title, advice=advice, evidence=record))
    return findings
