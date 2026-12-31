"""Canonical forms for everything that comes out of a tool's output.

Capture files are untrusted: hostnames and header values are written by the
system under test. Subjects end up inside suggested shell commands, so anything
that does not match these forms is rejected rather than escaped later.
"""
import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_HOSTNAME = re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})*\Z")
_PATH = re.compile(r"[A-Za-z0-9._~/%+-]*\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def text(value, limit=200):
    return _CONTROL.sub("", str(value)).strip()[:limit]


def ip(value):
    addr = ipaddress.ip_address(str(value).strip())
    if getattr(addr, "scope_id", None):
        raise ValueError("scoped IPv6 addresses are not supported")
    return addr.compressed


def is_ip(value):
    try:
        ip(value)
        return True
    except ValueError:
        return False


def hostname(value):
    name = str(value).strip().lower().rstrip(".")
    if name.startswith("*."):
        return "*." + hostname(name[2:])
    if not _HOSTNAME.match(name):
        raise ValueError(f"not a hostname: {text(name, 60)!r}")
    return name


def host(value):
    value = str(value).strip().strip("[]")
    return ip(value) if is_ip(value) else hostname(value)


def endpoint(addr, port):
    addr = host(addr)
    port = int(port)
    if not 0 < port < 65536:
        raise ValueError(f"bad port {port}")
    return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"


def url(value):
    parts = urlsplit(str(value).strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"need an http(s) URL, got {text(value, 60)!r}")
    netloc = host(parts.hostname)
    if ":" in netloc:
        netloc = f"[{netloc}]"
    if parts.port and parts.port != {"http": 80, "https": 443}[parts.scheme]:
        netloc += f":{parts.port}"
    path = parts.path or "/"
    if not _PATH.match(path):
        raise ValueError("URL path has characters that are not allowed")
    return f"{parts.scheme}://{netloc}{path}"


def subject(value):
    """Accept a URL, host:port, IP or hostname."""
    value = str(value).strip()
    if "://" in value:
        return url(value)
    match = re.match(r"(\[[^\]]+\]|[^:]+):(\d+)\Z", value)
    if match:
        return endpoint(*match.groups())
    return host(value)


def host_of(subj):
    if "://" in subj:
        return urlsplit(subj).hostname
    match = re.match(r"\[(.+)\]:\d+\Z|([^:]+):\d+\Z", subj)
    if match:
        return match.group(1) or match.group(2)
    return subj


def when(value):
    """ISO 8601 or epoch seconds -> epoch seconds. Naive times are taken as UTC."""
    if isinstance(value, (int, float)):
        return float(value)
    value = str(value).strip()
    if re.fullmatch(r"\d{9,11}(\.\d+)?", value):
        return float(value)
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.timestamp()


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
