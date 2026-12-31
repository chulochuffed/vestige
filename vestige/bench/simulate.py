#!/usr/bin/env python3
"""Synthetic benchmark: CGEF against two common ways of merging scan results.

A simulated world has claims that switch on and off. Noisy checks look at some
of them at random times. Each estimator then says what it thinks is true at the
end. This measures behaviour under the stated model, not real-world accuracy:
the "matched" scenario uses CGEF's own assumptions and therefore favours it,
the others deliberately break them.
"""
import argparse
import math
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vestige import algorithm, config  # noqa: E402

SCENARIOS = {
    # name: (true half-life days, true tpr, true fpr)
    "matched": (14, 0.97, 0.01),
    "volatile world (half-life 3d)": (3, 0.97, 0.01),
    "stable world (half-life 90d)": (90, 0.97, 0.01),
    "noisy sensor": (14, 0.80, 0.08),
}


def simulate(rng, half_life, tpr, fpr, days, checks):
    rate = math.log(2) / half_life / 2  # per-direction switching rate
    state, now, events = rng.random() < 0.5, 0.0, []
    for when in sorted(rng.uniform(0, days) for _ in range(checks)) + [days]:
        flip = 0.5 * (1 - math.exp(-2 * rate * (when - now)))
        if rng.random() < flip:
            state = not state
        now = when
        if when < days:
            hit = rng.random() < (tpr if state else fpr)
            events.append(algorithm.Event(when * algorithm.DAY, hit, "nmap-connect",
                                          len(events), str(len(events))))
    return state, events


def estimators(events, days, cfg):
    belief = algorithm.evaluate(events, 14, days * algorithm.DAY, cfg)
    return {
        "union (ever seen)": 1.0 if any(e.positive for e in events) else 0.0,
        "latest wins": (1.0 if events[-1].positive else 0.0) if events else 0.5,
        "cgef": belief.probability,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    cfg = config.DEFAULTS
    print(f"trials={args.trials} seed={args.seed} window=60d checks=0..6 per claim")
    print("Brier score (lower is better) / accuracy at 0.5\n")
    for name, params in SCENARIOS.items():
        rng = random.Random(args.seed)
        totals = {}
        for _ in range(args.trials):
            truth, events = simulate(rng, *params, days=60, checks=rng.randint(0, 6))
            for key, p in estimators(events, 60, cfg).items():
                score = totals.setdefault(key, [0.0, 0.0])
                score[0] += (p - truth) ** 2
                # an estimate of exactly 0.5 is half right
                score[1] += 0.5 if abs(p - 0.5) < 1e-12 else float((p > 0.5) == truth)
        print(name)
        for key, (brier, hits) in totals.items():
            print(f"  {key:<18} {brier / args.trials:.3f}   {hits / args.trials:.3f}")


if __name__ == "__main__":
    main()
