"""CGEF: coverage-gated evidence filter.

Belief that a claim is true at time t, from timestamped positive and negative
events. The state is a two-state Markov chain (claim true / false) observed
through noisy collectors; this is the standard HMM forward filter in continuous
time. What is specific to this tool is where negative events come from (only
collectors that examined the claim) and the discount on repeated same-family
observations. See docs/ALGORITHM.md.
"""
import math
from typing import NamedTuple

DAY = 86400.0


class Event(NamedTuple):
    time: float
    positive: bool
    method: str
    capture: int
    digest: str


class Step(NamedTuple):
    event: Event
    before: float
    weight: float  # signed log likelihood ratio after discounting
    after: float


class Belief(NamedTuple):
    probability: float
    peak: float
    conflict: float
    contested: bool
    last_seen: float | None     # last positive event
    last_checked: float | None  # last event of either sign
    trail: tuple


def decay(probability, elapsed, half_life, prior):
    """Relax towards the prior; the distance to it halves every half_life."""
    if elapsed <= 0:
        return probability
    return prior + (probability - prior) * 2.0 ** (-elapsed / half_life)


def likelihood_ratio(method, positive):
    tpr, fpr = method["tpr"], method["fpr"]
    return math.log(tpr / fpr) if positive else math.log((1 - tpr) / (1 - fpr))


def update(probability, llr):
    probability = min(max(probability, 1e-9), 1 - 1e-9)
    odds = math.log(probability / (1 - probability)) + llr
    return 1.0 / (1.0 + math.exp(-odds))


def discount(elapsed, rho, window):
    """Fraction of weight kept by a repeat that follows `elapsed` days later."""
    return 1.0 - rho * math.exp(-elapsed / window)


def evaluate(events, half_life, as_of, cfg):
    prior = cfg["prior"]
    # sort key uses the content digest, never insertion ids: import order
    # must not change the answer
    events = sorted((e for e in events if e.time <= as_of),
                    key=lambda e: (e.time, e.positive, e.method, e.digest))
    probability, previous, peak = prior, None, 0.0
    recent = {}  # family -> (polarity, time)
    trail = []
    for event in events:
        if previous is not None:
            probability = decay(probability, (event.time - previous) / DAY, half_life, prior)
        method = cfg["methods"][event.method]
        weight = likelihood_ratio(method, event.positive)
        family = method["family"]
        last = recent.get(family)
        if last and last[0] == event.positive:
            weight *= discount((event.time - last[1]) / DAY,
                               cfg["repeat_discount"], cfg["repeat_window_days"])
        recent[family] = (event.positive, event.time)
        before, probability = probability, update(probability, weight)
        trail.append(Step(event, before, weight, probability))
        peak = max(peak, probability)
        previous = event.time

    if previous is not None:
        probability = decay(probability, (as_of - previous) / DAY, half_life, prior)

    mass = {True: 0.0, False: 0.0}
    for step in trail:
        age = (as_of - step.event.time) / DAY
        mass[step.event.positive] += abs(step.weight) * 2.0 ** (-age / half_life)
    total = mass[True] + mass[False]
    conflict = 2 * min(mass.values()) / total if total else 0.0

    contested = False
    if trail:
        latest = trail[-1].event
        contested = any(
            s.event.positive != latest.positive
            and (latest.time - s.event.time) / DAY <= cfg["contest_window_days"]
            for s in trail)

    seen = [e.time for e in events if e.positive]
    return Belief(probability, peak, conflict, contested,
                  seen[-1] if seen else None,
                  events[-1].time if events else None, tuple(trail))


def status(belief, cfg):
    p = belief.probability
    if not belief.trail:
        return "unobserved"
    if belief.contested:
        return "contested"
    if p >= cfg["confirmed_at"]:
        return "confirmed"
    if p <= cfg["refuted_at"]:
        return "refuted"
    if belief.trail[-1].event.positive and belief.peak >= cfg["confirmed_at"]:
        return "stale"
    if p > 0.65:
        return "likely"
    if p < 0.35:
        return "doubtful"
    return "unknown"


def entropy(p):
    if p <= 0 or p >= 1:
        return 0.0
    return -(p * math.log2(p) + (1 - p) * math.log2(1 - p))


def expected_gain(probability, method, positive_factor=1.0, negative_factor=1.0):
    """Expected entropy removed (bits) by one more observation with `method`.

    The factors are the repeat discounts that would apply to each outcome.
    """
    tpr, fpr = method["tpr"], method["fpr"]
    p_hit = probability * tpr + (1 - probability) * fpr
    hit = update(probability, likelihood_ratio(method, True) * positive_factor)
    miss = update(probability, likelihood_ratio(method, False) * negative_factor)
    remaining = p_hit * entropy(hit) + (1 - p_hit) * entropy(miss)
    return max(0.0, entropy(probability) - remaining)
