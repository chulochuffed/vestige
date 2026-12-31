"""Offline parsers. None of them sends a packet; they read what you captured."""
import hashlib
from dataclasses import dataclass, field


class ParseError(ValueError):
    pass


@dataclass
class Capture:
    source: str
    observed_at: float
    digest: str = ""
    observations: list = field(default_factory=list)  # (subject, predicate, object, method)
    coverage: list = field(default_factory=list)      # (subject, predicate, selector, method)
    warnings: list = field(default_factory=list)

    def saw(self, subject, predicate, obj, method):
        self.observations.append((subject, predicate, obj, method))

    def examined(self, subject, predicate, selector, method):
        self.coverage.append((subject, predicate, selector, method))


def fingerprint(raw, *context):
    digest = hashlib.sha256(raw)
    for item in context:
        digest.update(b"\0" + str(item).encode())
    return digest.hexdigest()


from . import dig, generic, http, nmap, x509  # noqa: E402

PARSERS = {
    "nmap": nmap.parse,
    "dig": dig.parse,
    "http": http.parse,
    "x509": x509.parse,
    "names": generic.parse_names,
    "jsonl": generic.parse_jsonl,
}
