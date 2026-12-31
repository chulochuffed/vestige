"""Response headers saved with `curl -sS -D file -o /dev/null URL` (or -I)."""
import re
from email.utils import parsedate_to_datetime

from .. import normalize
from . import Capture, ParseError

SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy",
    "x-content-type-options", "x-frame-options", "referrer-policy",
)


def parse(raw, *, at=None, url=None, **_):
    if not url:
        raise ParseError("http captures need --url (curl does not record it)")
    target = normalize.url(url)
    blocks = [b for b in re.split(r"\r?\n\r?\n", raw.decode("latin-1"))
              if b.lstrip().startswith("HTTP/")]
    if not blocks:
        raise ParseError("no HTTP status line found")
    lines = blocks[-1].strip().splitlines()  # last hop when curl followed redirects
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        raise ParseError("unreadable status line") from None

    headers = []
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip().lower(), normalize.text(value)))

    if at is None:
        dated = dict(headers).get("date")
        if dated:
            try:
                at = parsedate_to_datetime(dated).timestamp()
            except (TypeError, ValueError):
                pass
    cap = Capture("curl", at)

    # redirects and error pages routinely drop headers the application does set
    if 200 <= status < 300:
        for predicate in ("header", "server", "cookie-no-secure", "cookie-no-httponly"):
            cap.examined(target, predicate, "*", "curl")
    else:
        cap.warnings.append(f"status {status}: missing headers will not count as absent")

    for name, value in headers:
        if name in SECURITY_HEADERS:
            cap.saw(target, "header", name, "curl")
        elif name == "server" and value:
            cap.saw(target, "server", value[:100], "curl")
        elif name == "set-cookie":
            pair, *attrs = value.split(";")
            cookie = normalize.text(pair.split("=")[0], 60)
            flags = {a.strip().split("=")[0].lower() for a in attrs}
            if target.startswith("https://") and "secure" not in flags:
                cap.saw(target, "cookie-no-secure", cookie, "curl")
            if "httponly" not in flags:
                cap.saw(target, "cookie-no-httponly", cookie, "curl")
    return cap
