# CGEF: coverage-gated evidence filter

## Problem

Given timestamped outputs of imperfect tools, each looking at only part of a
target, estimate for every claim the probability that it is true at time t.

## Input and output

Input, per claim c = (subject, predicate, object):

- positive events: a capture reported c;
- coverage records: a capture examined a set containing c;
- half-life H for the predicate, and (tpr, fpr) for each method.

Output: probability p(c, t), status, conflict index, and the trail of updates.

## 1. Negative events

A capture yields a negative event for c iff one of its coverage records matches
c and the capture did not report c. It is derived at evaluation time, so a claim
first learned from a later scan is still checked against earlier ones, and
import order cannot change results.

| Source | Counts as examined | Does not count |
|---|---|---|
| Nmap port | open and closed ports, incl. collapsed closed lists | filtered, open\|filtered, unprobed, host down |
| Nmap service | port with identified product; closed port | unidentified service |
| dig | NOERROR/NXDOMAIN for the queried type | SERVFAIL, REFUSED, other types |
| HTTP | 2xx final response | redirects, errors |
| openssl | the certificate fields | |
| name list | nothing | omission from a list |

## 2. Filter

State X in {true, false}, stationary probability π (config `prior`). Between
events separated by Δ:

    p' = π + (p - π) · 2^(-Δ/H)

This is the exact transition of a two-state continuous-time Markov chain with
switching rates a (true->false) and b (false->true), π = b/(a+b) and
a + b = ln2/H.

An event updates the log odds:

    logit p'' = logit p' + d · w
    w = ln(tpr/fpr)              positive
    w = ln((1-tpr)/(1-fpr))      negative

## 3. Repeat discount

If the previous event from the same method family had the same result, Δr days
earlier:

    d = 1 - ρ · e^(-Δr/W)        (ρ = 0.9, W = 1 day)

otherwise d = 1. This is a heuristic for correlated errors (same vantage point,
same firewall, same bug), not a derivation.

## 4. Conflict and status

With m+ and m- the sums of |d·w|·2^(-age/H) for positive and negative events:

    conflict = 2 · min(m+, m-) / (m+ + m-)      in [0, 1]

`contested`: an event opposing the latest one lies within the contest window.
Otherwise thresholds on p give confirmed / refuted; `stale` is a claim that once
reached the confirmed threshold, whose last event was positive, now below it.

## 5. Confidence of hypotheses (correlation)

    conf(h) = prior(rule) · Π b_i       b_i = p_i, or 1 - p_i for "absent"
    risk(h) = 20 · conf · impact · exposure

exposure is 1.0 for a public address, 0.5 private or reserved, 0.8 unknown.

## 6. Re-check selection

For method m on claim c, with H2 the binary entropy:

    P(hit) = p·tpr + (1-p)·fpr
    gain   = H2(p) - [P(hit)·H2(p_hit) + (1-P(hit))·H2(p_miss)]
    score  = gain · Σ(impact · rule prior of dependent hypotheses) / cost(m)

p_hit and p_miss include the repeat discount. With d < 1 the update is not a
proper Bayesian one, so gain is then a ranking heuristic. Checks under 0.05 bit
are dropped. Contested and stale claims get a base weight of 0.5.

## False positives

Addressed: absence without examination; repeated identical runs; old results;
error-page headers; NXDOMAIN attributed to the wrong name; duplicate files.
Not addressed: tarpits and IDS responses that fake open ports, per-vantage
differences, backported fixes behind old version strings, wildcard DNS.

## Complexity

For a claim with n events: O(n log n) time (sort), O(n²) worst case for the
contest scan when opposing events cluster, O(n) space. Evaluation over C claims
matches each against the coverage records R of its subject and predicate:
O(C·R + Σ n log n). Port range sets are expanded once and cached.

## Prior work

- HMM treatment of changing behaviour in trust systems, and criticism of ad hoc
  decay: ElSalamouny, Krukow, Sassone, "An analysis of the exponential decay
  principle in probabilistic trust models".
- Alternatives for combining uncertain evidence: Dempster-Shafer theory,
  subjective logic. A plain two-state filter was chosen because each number in
  `explain` can be checked by hand.

## Measurement

`python3 bench/simulate.py` compares CGEF with "ever seen" and "latest result
wins" on synthetic worlds. See TESTING.md for numbers and what they do not show.

## Tests

`tests/test_algorithm.py` checks the single-observation posterior, half-life,
refutation, contradiction, repeat discount, order independence, exclusion of
future events and information gain.
