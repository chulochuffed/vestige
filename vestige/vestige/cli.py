import argparse
import json
import logging
import os
import sqlite3
import sys
import time
from pathlib import Path

from . import (__version__, assess, collectors, config, correlate, engine, history,
               hypotheses, normalize, report)
from .db import Store
from .scope import parse_entry

log = logging.getLogger("vestige")
BANNER = f"vestige {__version__} :: what is still true?"
MAX_CAPTURE = 32 * 1024 * 1024


def table(headers, rows):
    if not rows:
        print("(none)")
        return
    rows = [[str(v) for v in row] for row in rows]
    widths = [min(60, max(len(r[i]) for r in rows + [headers])) for i in range(len(headers))]
    for row in [headers, ["-" * w for w in widths]] + rows:
        print("  ".join(v.ljust(w) for v, w in zip(row, widths)).rstrip())


def emit(data):
    print(json.dumps(data, indent=2, sort_keys=True))


def stamp(epoch):
    return normalize.iso(epoch) if epoch else "-"


class Context:
    def __init__(self, args):
        self.project = Path(args.project or os.environ.get("VESTIGE_PROJECT") or ".")
        if not (self.project / "vestige.db").exists():
            raise ValueError(f"no project in {self.project} (run: vestige init DIR)")
        self.cfg = config.load(self.project)
        self.store = Store(self.project / "vestige.db")
        handler = logging.FileHandler(self.project / "vestige.log")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(handler)
        log.setLevel(logging.INFO)

    def assess(self, as_of=None):
        as_of = normalize.when(as_of) if as_of else time.time()
        return assess.run(self.project, self.store, self.cfg, as_of)

    def close(self):
        self.store.close()
        for handler in list(log.handlers):
            handler.close()
            log.removeHandler(handler)


def cmd_init(args):
    project = Path(args.directory)
    project.mkdir(parents=True, exist_ok=True)
    if (project / "vestige.db").exists():
        raise ValueError(f"{project} already holds a project")
    Store(project / "vestige.db").close()
    print(f"created project in {project}")


def cmd_scope(ctx, args):
    if args.action == "list":
        table(["kind", "value", "mode"],
              [(k, v, "exclude" if x else "include") for k, v, x in ctx.store.scope()])
        return
    if not args.values:
        raise ValueError("give at least one domain, IP or CIDR")
    for value in args.values:
        kind, value = parse_entry(value)
        if args.action == "remove":
            if not ctx.store.drop_scope(kind, value):
                raise ValueError(f"not in scope list: {value}")
        else:
            ctx.store.set_scope(kind, value, args.action == "exclude")
        print(f"{args.action}: {value}")


def cmd_import(ctx, args):
    parser = collectors.PARSERS[args.type]
    at = normalize.when(args.at) if args.at else None
    failed = 0
    for number, name in enumerate(args.files, 1):
        prefix = f"[{number}/{len(args.files)}] {name}"
        try:
            path = Path(name)
            if path.stat().st_size > MAX_CAPTURE:
                raise ValueError("file larger than 32 MiB")
            raw = path.read_bytes()
            capture = parser(raw, at=at, url=args.url, endpoint=args.endpoint,
                             methods=ctx.cfg["methods"])
            if capture.observed_at is None:
                capture.observed_at = path.stat().st_mtime
                capture.warnings.append("no timestamp, using file mtime (--at overrides)")
            if capture.observed_at > time.time() + 300:
                capture.warnings.append("timestamp is in the future")
            capture.digest = collectors.fingerprint(
                raw, args.type, args.url or "", args.endpoint or "")
            cid = ctx.store.add_capture(capture)
        except (OSError, ValueError, AttributeError) as exc:
            print(f"{prefix}: error: {exc}", file=sys.stderr)
            log.error("import %s failed: %s", name, exc)
            failed += 1
            continue
        for warning in dict.fromkeys(capture.warnings):
            print(f"{prefix}: warning: {warning}", file=sys.stderr)
        if cid is None:
            print(f"{prefix}: already imported")
        else:
            print(f"{prefix}: capture {cid}, {len(capture.observations)} observations, "
                  f"{len(capture.coverage)} coverage records")
            log.info("imported %s as capture %s", name, cid)
    return 1 if failed else 0


def cmd_captures(ctx, args):
    if args.remove is not None:
        if not ctx.store.remove_capture(args.remove):
            raise ValueError(f"no capture {args.remove}")
        print(f"removed capture {args.remove}")
        return
    table(["id", "collector", "observed", "sha256"],
          [(i, s, stamp(t), d[:16]) for i, d, s, t in ctx.store.captures()])


def cmd_claims(ctx, args):
    result = ctx.assess(args.as_of)
    claims = [c for c in result.claims
              if (not args.status or c.status == args.status)
              and (not args.subject or args.subject in c.subject)]
    if args.json:
        emit([c.as_dict() for c in claims])
        return
    table(["id", "subject", "type", "value", "belief", "status", "last checked"],
          [(c.id, c.subject, c.predicate, c.object[:44], f"{c.belief.probability:.2f}",
            c.status, stamp(c.belief.last_checked)) for c in claims])


def cmd_explain(ctx, args):
    result = ctx.assess(args.as_of)
    matches = [c for c in result.claims if c.id.startswith(args.id)]
    if len(matches) != 1:
        raise ValueError("no such claim" if not matches else "ambiguous id prefix")
    claim = matches[0]
    b = claim.belief
    print(f"{claim.subject}  {claim.predicate} = {claim.object}")
    print(f"belief {b.probability:.3f} ({claim.status}) as of {stamp(result.as_of)}, "
          f"conflict {b.conflict:.2f}\n")
    table(["observed", "result", "method", "capture", "before", "weight", "after"],
          [(stamp(s.event.time), "present" if s.event.positive else "absent",
            s.event.method, s.event.capture, f"{s.before:.3f}", f"{s.weight:+.2f}",
            f"{s.after:.3f}") for s in b.trail])


def cmd_hypotheses(ctx, args):
    result = ctx.assess(args.as_of)
    data = assess.summary(result, ctx.store)
    if args.json:
        emit({"hypotheses": data["hypotheses"], "divergence": data["divergence"]})
        return
    table(["risk", "conf", "title", "subject", "scope", "claims"],
          [(h["risk"], f"{h['confidence']:.2f}", h["title"], h["subject"],
            "in" if h["in_scope"] else "OUT", ",".join(h["evidence"]))
           for h in data["hypotheses"]])
    for item in data["divergence"]:
        print(f"divergence: {item['subject']} lacks {item['header']}, "
              f"set by {len(item['peers_with'])} peers")


def cmd_next(ctx, args):
    result = ctx.assess(args.as_of)
    if not result.scope:
        print("No scope defined. Add authorised targets with: vestige scope add ...")
        return 1
    checks, skipped = result.checks(args.limit)
    if args.json:
        emit([{"score": round(c.score, 3), "bits": round(c.gain, 3), "method": c.method,
               "claim": c.claim.id, "command": c.command, "why": c.reasons} for c in checks])
        return
    if not checks:
        print("Nothing worth re-checking right now.")
    for number, check in enumerate(checks, 1):
        c = check.claim
        print(f"{number}. {c.subject} {c.predicate}={c.object} "
              f"[{c.status} {c.belief.probability:.2f}] gain {check.gain:.2f} bit, "
              f"score {check.score:.2f}")
        print(f"   $ {check.command}")
        print(f"   for: {'; '.join(check.reasons)}")
    if skipped:
        print(f"({skipped} claims outside scope were left out)")


def cmd_diff(ctx, args):
    def moment(value):
        if value.startswith("@"):
            return ctx.store.snapshot(int(value[1:]))[2]
        return normalize.when(value)

    start = moment(args.since)
    end = moment(args.until) if args.until else time.time()
    if end <= start:
        raise ValueError("--to must be later than --from")
    before = assess.run(ctx.project, ctx.store, ctx.cfg, start)
    after = assess.run(ctx.project, ctx.store, ctx.cfg, end)
    changes = history.diff(before.claims, after.claims, start, ctx.cfg)
    if args.json:
        emit({name: [c.as_dict() for c in claims] for name, claims in changes.items()})
        return
    print(f"{stamp(start)} -> {stamp(end)}")
    for name in history.ORDER:
        print(f"\n{name} ({len(changes[name])})")
        for c in changes[name]:
            print(f"  {c.id}  {c.subject}  {c.predicate}={c.object[:50]}"
                  f"  {c.belief.probability:.2f}")


def cmd_graph(ctx, args):
    edges = correlate.graph(ctx.assess(args.as_of).claims)
    if args.format == "dot":
        output = correlate.to_dot(edges)
    else:
        output = json.dumps(edges, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(output)
        print(f"wrote {args.output}")
    else:
        sys.stdout.write(output)


def cmd_report(ctx, args):
    result = ctx.assess(args.as_of)
    data = assess.summary(result, ctx.store)
    if args.format == "json":
        output = json.dumps(data, indent=2, sort_keys=True) + "\n"
    else:
        checks, _ = result.checks(15) if result.scope else ([], 0)
        output = report.render(data, checks, ctx.store.captures(result.as_of), args.title)
    Path(args.output).write_text(output, encoding="utf-8")
    print(f"wrote {args.output}")


def cmd_snapshot(ctx, args):
    result = ctx.assess(args.as_of)
    body = assess.summary(result, ctx.store)
    sid = ctx.store.add_snapshot(normalize.text(args.label), result.as_of,
                                 body["evidence_digest"], body["config_digest"], body)
    print(f"snapshot @{sid} saved ({len(body['claims'])} claims, "
          f"{len(body['hypotheses'])} hypotheses)")


def cmd_history(ctx, args):
    table(["snapshot", "label", "as of", "evidence", "config"],
          [(f"@{i}", label, stamp(t), e, c) for i, label, t, e, c in ctx.store.snapshots()])


def cmd_verify(ctx, args):
    """Re-run a snapshot and report whether it still reproduces."""
    _, _, as_of, evidence, cfg_digest, body = ctx.store.snapshot(args.id)
    fresh = assess.summary(assess.run(ctx.project, ctx.store, ctx.cfg, as_of), ctx.store)
    old = json.loads(body)
    reasons = []
    if fresh["evidence_digest"] != evidence:
        reasons.append("evidence up to that date changed (late import or removal)")
    if fresh["config_digest"] != cfg_digest:
        reasons.append("configuration changed")
    if json.loads(json.dumps(fresh)) == old:
        print(f"@{args.id} reproduces exactly")
        return 0
    print(f"@{args.id} does NOT reproduce: {'; '.join(reasons) or 'scope, rules or code changed'}")
    return 1


def cmd_config(ctx, args):
    if args.action == "show":
        emit(ctx.cfg)
    elif args.key is None or args.value is None:
        raise ValueError("usage: config set KEY VALUE")
    else:
        config.set_value(ctx.project, args.key, args.value)
        print(f"set {args.key} = {args.value}")


def cmd_rules(ctx, args):
    rules = hypotheses.load_rules(ctx.project / "rules.json")
    table(["id", "impact", "prior", "title"],
          [(r["id"], r["impact"], r["prior"], r["title"]) for r in rules])


def build_parser():
    parser = argparse.ArgumentParser(
        prog="vestige", description=BANNER,
        epilog="Offline: reads captured tool output and never touches the network. "
               "Use only on systems you own or are authorised in writing to test.")
    parser.add_argument("-p", "--project", help="project directory (or $VESTIGE_PROJECT)")
    parser.add_argument("--debug", action="store_true", help="show tracebacks")
    parser.add_argument("--version", action="version", version=BANNER)
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    def add(name, func, text, as_of=False, as_json=False):
        p = sub.add_parser(name, help=text, description=text)
        p.set_defaults(func=func)
        if as_of:
            p.add_argument("--as-of", help="evaluate at this ISO time (default: now)")
        if as_json:
            p.add_argument("--json", action="store_true", help="JSON output")
        return p

    add("init", cmd_init, "create a project").add_argument("directory")
    p = add("scope", cmd_scope, "manage authorised targets")
    p.add_argument("action", choices=["add", "exclude", "remove", "list"])
    p.add_argument("values", nargs="*")
    p = add("import", cmd_import, "import captured tool output")
    p.add_argument("type", choices=sorted(collectors.PARSERS))
    p.add_argument("files", nargs="+")
    p.add_argument("--at", help="observation time (ISO 8601)")
    p.add_argument("--url", help="URL that an http capture came from")
    p.add_argument("--endpoint", help="host:port that an x509 capture came from")
    add("captures", cmd_captures, "list or remove evidence sources").add_argument(
        "--remove", type=int, metavar="ID")
    p = add("claims", cmd_claims, "show claims and current belief", True, True)
    p.add_argument("--status", choices=["confirmed", "likely", "unknown", "doubtful",
                                        "refuted", "stale", "contested"])
    p.add_argument("--subject", help="substring filter")
    add("explain", cmd_explain, "show the evidence trail of a claim", True).add_argument("id")
    add("hypotheses", cmd_hypotheses, "ranked leads and peer divergence", True, True)
    add("next", cmd_next, "what to re-check next", True, True).add_argument(
        "--limit", type=int, default=10)
    p = add("diff", cmd_diff, "compare two moments", as_json=True)
    p.add_argument("--from", dest="since", required=True, help="ISO time or @snapshot")
    p.add_argument("--to", dest="until", help="ISO time or @snapshot (default: now)")
    p = add("graph", cmd_graph, "export relationships", True)
    p.add_argument("--format", choices=["dot", "json"], default="dot")
    p.add_argument("-o", "--output")
    p = add("report", cmd_report, "write an HTML or JSON report", True)
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--format", choices=["html", "json"], default="html")
    p.add_argument("--title", default="Vestige assessment")
    add("snapshot", cmd_snapshot, "save an assessment", True).add_argument("label")
    add("history", cmd_history, "list saved assessments")
    add("verify", cmd_verify, "check that a snapshot reproduces").add_argument("id", type=int)
    p = add("config", cmd_config, "show or change settings")
    p.add_argument("action", choices=["show", "set"])
    p.add_argument("key", nargs="?")
    p.add_argument("value", nargs="?")
    add("rules", cmd_rules, "validate and list hypothesis rules")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    ctx = None
    try:
        if args.func is cmd_init:
            cmd_init(args)
            return 0
        ctx = Context(args)
        return args.func(ctx, args) or 0
    except (ValueError, OSError, sqlite3.Error, KeyError) as exc:
        if args.debug:
            raise
        log.error("%s: %s", args.command, exc)
        print(f"vestige: error: {exc}", file=sys.stderr)
        return 2
    finally:
        if ctx:
            ctx.close()
