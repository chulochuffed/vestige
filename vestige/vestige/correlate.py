"""Relationship graph, shared-infrastructure clusters and peer divergence."""
from collections import defaultdict

from . import normalize
from .collectors.http import SECURITY_HEADERS

EDGE_PREDICATES = ("resolves", "cname", "cert-san", "cert-fp", "port")


def graph(claims, floor=0.5):
    edges = []
    for c in claims:
        if c.predicate not in EDGE_PREDICATES or c.belief.probability <= floor:
            continue
        if c.predicate == "port":
            target = f"{c.subject} {c.object}"
        elif c.predicate == "cert-fp":
            target = f"cert:{c.object[:12]}"
        else:
            target = c.object
        edges.append((c.subject, c.predicate, target, round(c.belief.probability, 3)))
    return sorted(edges)


def to_dot(edges):
    def quote(s):
        return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
    lines = ["digraph vestige {", "  rankdir=LR;", "  node [shape=box, fontsize=10];"]
    for source, label, target, p in edges:
        style = "solid" if p >= 0.85 else "dashed"
        lines.append(f"  {quote(source)} -> {quote(target)}"
                     f" [label={quote(f'{label} {p:.2f}')}, style={style}];")
    return "\n".join(lines + ["}"]) + "\n"


def clusters(claims, floor=0.5):
    """Group hosts that share an address, a CNAME or a certificate."""
    parent = {}

    def find(node):
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for c in claims:
        if c.belief.probability <= floor:
            continue
        left = normalize.host_of(c.subject)
        if c.predicate in ("resolves", "cname"):
            right = c.object
        elif c.predicate == "cert-fp":
            right = "cert:" + c.object
        else:
            continue
        parent[find(left)] = find(right)

    groups = defaultdict(set)
    for node in list(parent):
        if not node.startswith("cert:"):
            groups[find(node)].add(node)
    return sorted(sorted(g) for g in groups.values() if len(g) > 1)


def divergence(claims, cfg, min_peers=3, majority=2 / 3):
    """Sites on shared infrastructure that lack a header most of their peers set.

    An inconsistency inside one cluster is a better lead than a generic missing
    header: it shows the control is deployed and this one was left out.
    """
    state = {}
    for c in claims:
        if c.predicate == "header" and "://" in c.subject:
            state[(c.subject, c.object)] = c.belief.probability
    sites = {subject for subject, _ in state}
    out = []
    for group in clusters(claims):
        peers = sorted(s for s in sites if normalize.host_of(s) in group)
        for name in SECURITY_HEADERS:
            # a header nobody ever set has no claim at all, so it cannot diverge
            known = [(s, state[(s, name)]) for s in peers if (s, name) in state]
            have = [s for s, p in known if p >= cfg["confirmed_at"]]
            lack = [s for s, p in known if p <= cfg["refuted_at"]]
            decided = len(have) + len(lack)
            if decided >= min_peers and lack and len(have) / decided >= majority:
                out.extend({"subject": s, "header": name, "peers_with": have} for s in lack)
    return out
