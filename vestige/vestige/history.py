"""Compare what was true at two moments, without mistaking silence for change."""
ORDER = ("appeared", "removed", "disputed", "decayed", "unexamined", "persisting")


def diff(before, after, start, cfg):
    """before/after: claim lists evaluated at the two moments.

    appeared   - believed now, was not believed then
    removed    - believed then, refuted by checks made since
    disputed   - believed then, contradicted or weakened by new evidence, not settled
    decayed    - believed then, nobody looked since, no longer certain enough
    unexamined - believed then and now, but nobody looked since
    persisting - checked again and still believed
    """
    high, low = cfg["confirmed_at"], cfg["refuted_at"]
    old = {c.id: c for c in before}
    out = {name: [] for name in ORDER}
    for claim in after:
        prev = old.get(claim.id)
        was = prev is not None and prev.belief.probability >= high
        now = claim.belief.probability
        fresh = any(s.event.time > start for s in claim.belief.trail)
        if now >= high:
            if not was:
                out["appeared"].append(claim)
            else:
                out["persisting" if fresh else "unexamined"].append(claim)
        elif was:
            if not fresh:
                out["decayed"].append(claim)
            else:
                out["removed" if now <= low else "disputed"].append(claim)
    return out
