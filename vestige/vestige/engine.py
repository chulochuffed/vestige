"""Turns stored observations and coverage into evaluated claims."""
import hashlib
from collections import defaultdict
from typing import NamedTuple

from . import algorithm
from .collectors.nmap import expand


class Claim(NamedTuple):
    id: str
    subject: str
    predicate: str
    object: str
    belief: algorithm.Belief
    status: str

    def as_dict(self):
        b = self.belief
        return {"id": self.id, "subject": self.subject, "predicate": self.predicate,
                "object": self.object, "belief": round(b.probability, 4),
                "status": self.status, "conflict": round(b.conflict, 3),
                "last_seen": b.last_seen, "last_checked": b.last_checked}


def claim_id(subject, predicate, obj):
    return hashlib.sha256(f"{subject}\0{predicate}\0{obj}".encode()).hexdigest()[:10]


def covers(selector, predicate, obj, cache):
    if selector == "*":
        return True
    if selector.startswith("="):
        return obj == selector[1:]
    if predicate == "service" and selector.startswith("closed "):
        return covers(selector[7:], "port", obj.split(" ")[0], cache)
    if predicate == "port":
        if selector not in cache:
            proto, ranges = selector.split(":", 1)
            cache[selector] = (proto, expand(ranges))
        proto, ports = cache[selector]
        o_proto, _, number = obj.partition("/")
        return o_proto == proto and number.isdigit() and int(number) in ports
    if predicate == "resolves":
        return selector == ("AAAA" if ":" in obj else "A")
    if predicate == "service":
        return obj.split(" ")[0] == selector
    return False


def evaluate(store, cfg, as_of, expected=()):
    """Evaluate every claim as of a moment in time.

    `expected` holds (predicate, object) pairs that rules need to know are
    absent. They become claims for every subject where someone looked.
    """
    positives = defaultdict(list)
    for subj, pred, obj, method, when, cid, digest in store.observations(as_of):
        positives[(subj, pred, obj)].append(
            algorithm.Event(when, True, method, cid, digest))

    covered = defaultdict(list)
    for subj, pred, selector, method, when, cid, digest in store.coverage(as_of):
        covered[(subj, pred)].append((selector, method, when, cid, digest))

    keys = set(positives)
    cache = {}
    for (subj, pred), rows in covered.items():
        for wanted_pred, wanted_obj in expected:
            if wanted_pred == pred and any(
                    covers(r[0], pred, wanted_obj, cache) for r in rows):
                keys.add((subj, pred, wanted_obj))
        keys.update((subj, pred, r[0][1:]) for r in rows if r[0].startswith("="))

    claims = []
    for key in sorted(keys):
        subj, pred, obj = key
        events = list(positives.get(key, ()))
        hits = {e.capture for e in events}
        checked = set()
        for selector, method, when, cid, digest in covered.get((subj, pred), ()):
            if cid not in hits and cid not in checked and covers(selector, pred, obj, cache):
                checked.add(cid)
                events.append(algorithm.Event(when, False, method, cid, digest))
        half_life = cfg["half_life_days"].get(pred, 30)
        belief = algorithm.evaluate(events, half_life, as_of, cfg)
        claims.append(Claim(claim_id(*key), subj, pred, obj, belief,
                            algorithm.status(belief, cfg)))
    return claims


def evidence_digest(store, as_of):
    digest = hashlib.sha256()
    for row in sorted(r[1] for r in store.captures(as_of)):
        digest.update(row.encode())
    return digest.hexdigest()[:16]
