"""Self-contained HTML report: no scripts, no external assets."""
from html import escape

from . import normalize

STYLE = """
body{font:14px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:70rem;padding:0 1rem;color:#1b1f23}
table{border-collapse:collapse;width:100%;margin:.5rem 0 2rem}
th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#f3f5f7}code{font-size:12px}.muted{color:#656d76}
"""


def _table(headers, rows):
    if not rows:
        return '<p class="muted">Nothing to show.</p>'
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(v))}</td>" for v in row) + "</tr>"
                   for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def render(data, checks, captures, title):
    hyps = [(h["risk"], f'{h["confidence"]:.2f}', h["title"], h["subject"],
             "yes" if h["in_scope"] else "NO", ", ".join(h["evidence"]), h["verify"])
            for h in data["hypotheses"]]
    claims = [(c["id"], c["subject"], c["predicate"], c["object"], f'{c["belief"]:.2f}',
               c["status"], normalize.iso(c["last_checked"]) if c["last_checked"] else "-")
              for c in data["claims"]]
    plan = [(f"{c.score:.2f}", f"{c.gain:.2f}", c.command, "; ".join(c.reasons))
            for c in checks]
    diverge = [(d["subject"], d["header"], ", ".join(d["peers_with"]))
               for d in data["divergence"]]
    sources = [(cid, src, normalize.iso(at), digest[:16])
               for cid, digest, src, at in captures]
    sections = [
        ("Hypotheses (unverified leads)",
         _table(["Risk", "Conf.", "Title", "Subject", "In scope", "Claims", "Verify"], hyps)),
        ("Suggested re-checks",
         _table(["Score", "Bits", "Command", "Why"], plan)),
        ("Peer divergence", _table(["Site", "Missing header", "Peers that set it"], diverge)),
        ("Claims", _table(["ID", "Subject", "Type", "Value", "Belief", "Status",
                           "Last checked"], claims)),
        ("Relationships", _table(["From", "Relation", "To", "Belief"], data["relationships"])),
        ("Evidence sources", _table(["ID", "Collector", "Observed", "SHA-256 (16)"], sources)),
    ]
    body = "".join(f"<h2>{escape(name)}</h2>{content}" for name, content in sections)
    return (
        '<!DOCTYPE html>\n<html lang="en"><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        'style-src \'unsafe-inline\'">'
        f"<title>{escape(title)}</title><style>{STYLE}</style><h1>{escape(title)}</h1>"
        f'<p class="muted">As of {data["as_of"]} &middot; evidence {data["evidence_digest"]}'
        f' &middot; config {data["config_digest"]}</p>'
        "<p>Belief values are model estimates from assumed collector reliabilities. "
        "Hypotheses need manual verification before they are reported as findings.</p>"
        f"{body}</html>\n")
