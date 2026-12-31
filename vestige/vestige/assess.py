"""One evaluation pass that every command shares."""
from typing import NamedTuple

from . import config, correlate, engine, hypotheses, normalize, planner, risk
from .scope import Scope


class Assessment(NamedTuple):
    as_of: float
    cfg: dict
    claims: list
    hypotheses: list
    ranked: list
    divergence: list
    scope: Scope

    def checks(self, limit=10):
        return planner.plan(self.hypotheses, self.claims, self.cfg, self.scope, self.as_of, limit)


def run(project, store, cfg, as_of):
    rules = hypotheses.load_rules(project / "rules.json")
    claims = engine.evaluate(store, cfg, as_of, hypotheses.expected_claims(rules))
    found = hypotheses.generate(claims, rules, as_of, cfg)
    return Assessment(as_of, cfg, claims, found, risk.rank(found, claims),
                      correlate.divergence(claims, cfg), Scope(store.scope()))


def summary(result, store):
    """JSON-ready form. Identical evidence, config and as_of give identical output."""
    return {
        "as_of": normalize.iso(result.as_of),
        "evidence_digest": engine.evidence_digest(store, result.as_of),
        "config_digest": config.digest(result.cfg),
        "claims": [c.as_dict() for c in result.claims],
        "hypotheses": [
            {"id": h.id, "rule": h.rule, "title": h.title, "subject": h.subject,
             "confidence": round(h.confidence, 4), "impact": h.impact, "exposure": factor,
             "risk": score, "in_scope": result.scope.allows(h.subject),
             "evidence": [c.id for c, _ in h.claims], "verify": h.verify}
            for score, factor, h in result.ranked],
        "divergence": result.divergence,
        "relationships": correlate.graph(result.claims),
        "clusters": correlate.clusters(result.claims),
    }
