"""Which re-check removes the most uncertainty that matters, per unit of effort."""
import shlex
from typing import NamedTuple

from . import algorithm, normalize

PREDICATE_METHODS = {
    "port": ("nmap-syn", "nmap-connect"), "service": ("nmap-sv",), "tls": ("nmap-tls",),
    "resolves": ("dig",), "cname": ("dig",), "nxdomain": ("dig",),
    "header": ("curl",), "server": ("curl",), "cookie-no-secure": ("curl",),
    "cookie-no-httponly": ("curl",), "cert-fp": ("openssl",), "cert-san": ("openssl",),
    "cert-expires": ("openssl",), "cert-self-signed": ("openssl",),
}
UDP_METHODS = ("nmap-udp",)
MIN_GAIN_BITS = 0.05


class Check(NamedTuple):
    score: float
    gain: float
    method: str
    claim: object
    command: str
    reasons: tuple


def command_for(method, claim):
    subj, obj = claim.subject, claim.object
    target = normalize.host_of(subj)
    q = shlex.quote
    six = "-6 " if ":" in target and normalize.is_ip(target) else ""
    if method.startswith("nmap"):
        if claim.predicate == "tls":
            port = subj.rsplit(":", 1)[1]
            return f"nmap {six}-Pn -p {int(port)} --script ssl-enum-ciphers {q(target)} -oX recheck.xml"
        port = obj.split(" ")[0].partition("/")[2]
        flag = {"nmap-syn": "-sS", "nmap-connect": "-sT", "nmap-udp": "-sU",
                "nmap-sv": "-sV"}[method]
        return f"nmap {six}-Pn {flag} -p {int(port)} {q(target)} -oX recheck.xml"
    if method == "dig":
        rtype = "AAAA" if claim.predicate == "resolves" and ":" in obj else "A"
        return f"dig {q(subj)} {rtype} > recheck.dig"
    if method == "curl":
        return f"curl -sS -D recheck.headers -o /dev/null {q(subj)}"
    if method == "openssl":
        sni = "" if normalize.is_ip(target) else f" -servername {q(target)}"
        return (f"openssl s_client -connect {q(subj)}{sni} </dev/null 2>/dev/null | "
                "openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 "
                "-ext subjectAltName > recheck.x509")
    return "manual check"


def _gain(claim, name, cfg, as_of):
    method = cfg["methods"][name]
    factors = {True: 1.0, False: 1.0}
    for step in reversed(claim.belief.trail):
        if cfg["methods"][step.event.method]["family"] == method["family"]:
            elapsed = (as_of - step.event.time) / algorithm.DAY
            factors[step.event.positive] = algorithm.discount(
                elapsed, cfg["repeat_discount"], cfg["repeat_window_days"])
            break
    return algorithm.expected_gain(claim.belief.probability, method,
                                   factors[True], factors[False])


def plan(hypotheses, claims, cfg, scope, as_of, limit=10):
    """Returns (checks, number of claims skipped because they are out of scope)."""
    weights = {}
    for h in hypotheses:
        for claim, _ in h.claims:
            # weight by what the rule is worth if it holds, not by current
            # confidence, or decayed leads would never be re-checked
            entry = weights.setdefault(claim.id, [claim, 0.0, []])
            entry[1] += h.impact * h.prior
            entry[2].append(f"{h.rule} @ {h.subject}")

    # open questions are worth settling even when no rule depends on them yet
    for claim in claims:
        if claim.status in ("contested", "stale") and claim.id not in weights:
            weights[claim.id] = [claim, 0.5, [f"{claim.status} claim"]]

    checks, skipped = [], 0
    for claim, weight, reasons in weights.values():
        if not scope.allows(claim.subject):
            skipped += 1
            continue
        names = PREDICATE_METHODS.get(claim.predicate, ("manual",))
        if claim.predicate == "port" and claim.object.startswith("udp/"):
            names = UDP_METHODS
        best = None
        for name in names:
            gain = _gain(claim, name, cfg, as_of)
            score = gain * weight / cfg["methods"][name]["cost"]
            if best is None or score > best[0]:
                best = (score, gain, name)
        score, gain, name = best
        if gain >= MIN_GAIN_BITS:
            checks.append(Check(score, gain, name, claim, command_for(name, claim),
                                tuple(sorted(set(reasons)))))
    checks.sort(key=lambda c: (-c.score, c.claim.id))
    return checks[:limit], skipped
