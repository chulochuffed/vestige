"""Plain name lists, and a JSON-lines format for anything else."""
import json

from .. import normalize
from . import Capture, ParseError


def _check_shape(subj, predicate, obj):
    """Rules and the planner rely on what a subject looks like for each type."""
    is_url = "://" in subj
    is_endpoint = not is_url and normalize.host_of(subj) != subj
    if predicate in ("header", "server", "cookie-no-secure", "cookie-no-httponly"):
        ok, wanted = is_url, "a URL"
    elif predicate == "tls" or predicate.startswith("cert-"):
        ok, wanted = is_endpoint, "host:port"
    elif predicate in ("port", "service", "resolves", "cname", "nxdomain", "listed"):
        ok, wanted = not is_url and not is_endpoint, "a host or IP"
    else:
        return
    if not ok:
        raise ValueError(f"{predicate} needs {wanted} as subject")
    if predicate == "cert-expires":
        normalize.when(obj)
    if predicate in ("port", "service"):
        proto, _, port = obj.split(" ")[0].partition("/")
        if proto not in ("tcp", "udp") or not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError("port and service objects start with tcp/N or udp/N")


def parse_names(raw, *, at=None, **_):
    """One hostname per line. A list says nothing about names it leaves out."""
    cap = Capture("name-list", at)
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            cap.saw(normalize.hostname(line), "listed", "yes", "name-list")
        except ValueError:
            cap.warnings.append("skipped a malformed line")
    if not cap.observations:
        raise ParseError("no hostnames found")
    return cap


def parse_jsonl(raw, *, at=None, methods=(), **_):
    """{"subject", "predicate", "object", "present": bool, "method": optional}

    One file is one capture, so it has one timestamp (--at or file time).
    "present": false records that you looked and it was not there.
    """
    cap = Capture("jsonl", at)
    for number, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            subj = normalize.subject(row["subject"])
            predicate = normalize.text(row["predicate"], 40)
            obj = normalize.text(row["object"])
            present = row.get("present", True)
            method = row.get("method", "manual")
            _check_shape(subj, predicate, obj)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ParseError(f"line {number}: {exc}") from None
        if not isinstance(present, bool) or not predicate or not obj:
            raise ParseError(f"line {number}: bad field value")
        if method not in methods:
            raise ParseError(f"line {number}: unknown method {normalize.text(method, 30)!r}")
        selector = "=" + obj  # by default an absence speaks only about this value
        if predicate == "port":
            proto, _, port = obj.partition("/")
            selector = f"{proto}:{int(port)}"
        if present:
            cap.saw(subj, predicate, obj, method)
        else:
            cap.examined(subj, predicate, selector, method)
    return cap
