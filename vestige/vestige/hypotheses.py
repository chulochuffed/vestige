"""Rule matching. A hypothesis is a lead to verify, never a confirmed finding."""
import json
import re
from pathlib import Path
from typing import NamedTuple

from . import normalize

RULES_PATH = Path(__file__).parent / "data" / "rules.json"


class Hypothesis(NamedTuple):
    id: str
    rule: str
    title: str
    subject: str
    impact: int
    prior: float
    confidence: float
    claims: tuple  # (claim, needed_present)
    verify: str


def load_rules(extra=None):
    rules = json.loads(RULES_PATH.read_text())
    if extra and extra.exists():
        rules += json.loads(extra.read_text())
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise ValueError("rules.json must be a list of objects")
    seen = set()
    for rule in rules:
        missing = {"id", "title", "impact", "prior", "when", "verify"} - set(rule)
        if missing:
            raise ValueError(f"rule {rule.get('id', '?')}: missing {sorted(missing)}")
        if rule["id"] in seen or not 0 < rule["prior"] <= 1 or not 1 <= rule["impact"] <= 5:
            raise ValueError(f"rule {rule['id']}: duplicate id, or prior/impact out of range")
        if not rule["when"] or any("predicate" not in c for c in rule["when"]):
            raise ValueError(f"rule {rule['id']}: every condition needs a predicate")
        if any(c.get("absent") and "object" not in c for c in rule["when"]):
            raise ValueError(f"rule {rule['id']}: 'absent' needs a literal object")
        for pattern in [rule.get("subject")] + [c.get("match") for c in rule["when"]]:
            try:
                re.compile(pattern or "")
            except (re.error, TypeError) as exc:
                raise ValueError(f"rule {rule['id']}: bad pattern {pattern!r}: {exc}") from None
        seen.add(rule["id"])
    return rules


def expected_claims(rules):
    return {(c["predicate"], c["object"])
            for r in rules for c in r["when"] if c.get("absent")}


def _matches(claim, cond, as_of):
    if claim.predicate != cond["predicate"]:
        return False
    if "object" in cond and claim.object != cond["object"]:
        return False
    if "match" in cond and not re.fullmatch(cond["match"], claim.object):
        return False
    if cond.get("expired") and normalize.when(claim.object) > as_of:
        return False
    return True


def generate(claims, rules, as_of, cfg):
    by_subject = {}
    for claim in claims:
        by_subject.setdefault(claim.subject, []).append(claim)

    found = []
    for rule in rules:
        first, *rest = rule["when"]
        for subject, own in by_subject.items():
            if "subject" in rule and not re.fullmatch(rule["subject"], subject):
                continue
            for lead in own:
                if not _matches(lead, first, as_of):
                    continue
                chosen = [(lead, not first.get("absent", False))]
                for cond in rest:
                    pool = by_subject.get(lead.object, []) if cond.get("on") == "object" else own
                    options = [c for c in pool if _matches(c, cond, as_of)]
                    if not options:
                        break
                    want = not cond.get("absent", False)
                    best = max(options, key=lambda c: c.belief.probability if want
                               else 1 - c.belief.probability)
                    chosen.append((best, want))
                else:
                    found.extend(_build(rule, subject, chosen, cfg))
    found.sort(key=lambda h: (-h.confidence * h.impact, h.subject, h.rule))
    return found


def _build(rule, subject, chosen, cfg):
    confidence = rule["prior"]
    for claim, want in chosen:
        p = claim.belief.probability
        confidence *= p if want else 1 - p
    if confidence < cfg["min_hypothesis"]:
        return []
    lead = chosen[0][0]
    return [Hypothesis(f"{rule['id']}:{lead.id}", rule["id"], rule["title"], subject,
                       rule["impact"], rule["prior"], confidence, tuple(chosen),
                       rule["verify"])]
