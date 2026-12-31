"""Output of:
openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 -ext subjectAltName
"""
import re
import ssl

from .. import normalize
from . import Capture, ParseError


def parse(raw, *, at=None, endpoint=None, **_):
    if not endpoint:
        raise ParseError("x509 captures need --endpoint host:port")
    target = normalize.subject(endpoint)
    body = raw.decode("utf-8", "replace")
    fields = dict(re.findall(r"^\s*(subject|issuer|notAfter|sha256 Fingerprint)=\s*(.*)$",
                             body, re.M | re.I))
    fields = {k.lower(): v.strip() for k, v in fields.items()}
    print_ = fields.get("sha256 fingerprint", "").replace(":", "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", print_) or "notafter" not in fields:
        raise ParseError("need -fingerprint -sha256 and -dates in the openssl output")

    cap = Capture("openssl", at)
    for predicate in ("cert-fp", "cert-san", "cert-expires", "cert-self-signed"):
        cap.examined(target, predicate, "*", "openssl")
    cap.saw(target, "cert-fp", print_, "openssl")
    expires = ssl.cert_time_to_seconds(fields["notafter"])
    cap.saw(target, "cert-expires", normalize.iso(expires), "openssl")
    if fields.get("subject") and fields.get("subject") == fields.get("issuer"):
        cap.saw(target, "cert-self-signed", "yes", "openssl")
    for name in re.findall(r"DNS:([^,\s]+)", body):
        try:
            cap.saw(target, "cert-san", normalize.hostname(name), "openssl")
        except ValueError:
            cap.warnings.append("skipped a malformed SAN")
    return cap
