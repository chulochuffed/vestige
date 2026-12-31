"""risk = confidence x impact x exposure, shown with its factors."""
import ipaddress

from . import normalize


def exposure(subject, claims):
    """1.0 public address, 0.5 private-only, 0.8 when no address is known."""
    target = normalize.host_of(subject)
    if normalize.is_ip(target):
        addresses = [target]
    else:
        addresses = [c.object for c in claims
                     if c.subject == target and c.predicate == "resolves"
                     and c.belief.probability > 0.5]
    if not addresses:
        return 0.8
    public = any(ipaddress.ip_address(a).is_global for a in addresses)
    return 1.0 if public else 0.5


def rank(hypotheses, claims):
    index = [c for c in claims if c.predicate == "resolves"]
    rows = []
    for h in hypotheses:
        factor = exposure(h.subject, index)
        score = 20 * h.confidence * h.impact * factor  # 0..100
        rows.append((round(score, 1), factor, h))
    rows.sort(key=lambda r: (-r[0], r[2].subject, r[2].rule))
    return rows
