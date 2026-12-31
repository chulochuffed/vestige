import ipaddress

from . import normalize


def parse_entry(value):
    value = value.strip()
    try:
        return "net", str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return "domain", normalize.hostname(value.removeprefix("*."))


class Scope:
    def __init__(self, entries):
        """entries: (kind, value, excluded) rows."""
        self.entries = list(entries)

    def __bool__(self):
        return any(not excluded for _, _, excluded in self.entries)

    @staticmethod
    def _matches(kind, value, target):
        if kind == "net":
            return normalize.is_ip(target) and \
                ipaddress.ip_address(target) in ipaddress.ip_network(value)
        return target == value or target.endswith("." + value)

    def allows(self, subj):
        target = normalize.host_of(subj)
        hits = [excluded for kind, value, excluded in self.entries
                if self._matches(kind, value, target)]
        return bool(hits) and not any(hits)
