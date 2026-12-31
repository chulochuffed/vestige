"""End-to-end through the command line, with the network disabled."""
import contextlib
import io
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vestige.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def refuse(*args, **kwargs):
    raise AssertionError("network access attempted")


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.project = str(Path(self.tmp.name) / "p")
        patcher = mock.patch.object(socket, "socket", refuse)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.run_cli("init", self.project)
        self.run_cli("scope", "add", "example.test", "203.0.113.0/24")

    def run_cli(self, *args, expect=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["-p", self.project, *args])
        self.assertEqual(code, expect, out.getvalue() + err.getvalue())
        return out.getvalue() + err.getvalue()

    def load(self, when, *files):
        for kind, name, *extra in files:
            self.run_cli("import", kind, str(EXAMPLES / name), "--at", when, *extra)

    def load_week_one(self):
        self.load("2026-11-02T09:00:00Z",
                  ("dig", "week1.dig"),
                  ("http", "www.headers", "--url", "https://www.example.test/"),
                  ("http", "shop.headers", "--url", "https://shop.example.test/"),
                  ("http", "admin.headers", "--url", "https://admin.example.test/"),
                  ("http", "api.headers", "--url", "https://api.example.test/"),
                  ("x509", "www.x509", "--endpoint", "www.example.test:443"))
        self.run_cli("import", "nmap", str(EXAMPLES / "week1.xml"))

    def claims(self, as_of):
        out = self.run_cli("claims", "--json", "--as-of", as_of)
        return {(c["subject"], c["predicate"], c["object"]): c for c in json.loads(out)}

    def test_full_workflow(self):
        self.load_week_one()
        out = self.run_cli("hypotheses", "--as-of", "2026-11-02T12:00:00Z")
        self.assertIn("takeover", out)
        self.assertIn("lacks strict-transport-security", out)
        self.run_cli("snapshot", "week1", "--as-of", "2026-11-02T12:00:00Z")

        self.run_cli("import", "nmap", str(EXAMPLES / "week3.xml"))
        now = self.claims("2026-11-16T12:00:00Z")
        # closed in the second scan, so refuted
        self.assertEqual(now[("203.0.113.10", "port", "tcp/6379")]["status"], "refuted")
        # never probed by the second scan, so only aged
        self.assertEqual(now[("203.0.113.10", "port", "tcp/8080")]["status"], "stale")

        diff = json.loads(self.run_cli("diff", "--json", "--from", "@1",
                                       "--to", "2026-11-16T12:00:00Z"))
        removed = {c["object"] for c in diff["removed"] if c["predicate"] == "port"}
        decayed = {c["object"] for c in diff["decayed"] if c["predicate"] == "port"}
        self.assertEqual(removed, {"tcp/6379"})
        self.assertIn("tcp/8080", decayed)
        self.assertIn("reproduces exactly", self.run_cli("verify", "1"))

        out = self.run_cli("next", "--as-of", "2026-11-16T12:00:00Z")
        self.assertIn("dig old.example.test", out)

        for fmt in ("html", "json"):
            target = Path(self.tmp.name) / f"r.{fmt}"
            self.run_cli("report", "--format", fmt, "-o", str(target),
                         "--as-of", "2026-11-16T12:00:00Z")
            self.assertGreater(target.stat().st_size, 500)
        self.assertIn("digraph", self.run_cli("graph", "--as-of", "2026-11-02T12:00:00Z"))

    def test_import_order_does_not_change_results(self):
        files = [str(EXAMPLES / n) for n in ("week1.xml", "week3.xml")]
        self.run_cli("import", "nmap", *files)
        first = self.claims("2026-11-20T00:00:00Z")
        self.run_cli("captures", "--remove", "1")
        self.run_cli("captures", "--remove", "2")
        self.run_cli("import", "nmap", *files[::-1])
        self.assertEqual(first, self.claims("2026-11-20T00:00:00Z"))

    def test_duplicate_and_bad_imports(self):
        good = str(EXAMPLES / "week1.xml")
        self.run_cli("import", "nmap", good)
        self.assertIn("already imported", self.run_cli("import", "nmap", good))
        bad = Path(self.tmp.name) / "bad.xml"
        bad.write_bytes(b"\x00\x01")
        self.assertIn("error", self.run_cli("import", "nmap", str(bad), good, expect=1))
        self.run_cli("import", "nmap", "/nonexistent", expect=1)

    def test_changed_evidence_breaks_verification(self):
        self.load_week_one()
        self.run_cli("snapshot", "a", "--as-of", "2026-11-03T00:00:00Z")
        self.run_cli("captures", "--remove", "1")
        self.assertIn("does NOT reproduce", self.run_cli("verify", "1", expect=1))

    def test_config_validation(self):
        self.run_cli("config", "set", "half_life_days.port", "7")
        self.run_cli("config", "set", "half_life_days.port", "-1", expect=2)
        self.run_cli("config", "set", "nonsense", "1", expect=2)
        shown = json.loads(self.run_cli("config", "show"))
        self.assertEqual(shown["half_life_days"]["port"], 7)

    def test_broken_user_rules_are_reported(self):
        rule = {"id": "x", "title": "t", "impact": 1, "prior": 0.5, "verify": "v",
                "when": [{"predicate": "port", "match": "("}]}
        (Path(self.project) / "rules.json").write_text(json.dumps([rule]))
        self.assertIn("bad pattern", self.run_cli("rules", expect=2))
        self.run_cli("config", "set", "half_life_days.port", "NaN", expect=2)

    def test_next_requires_scope(self):
        self.run_cli("scope", "remove", "example.test")
        self.run_cli("scope", "remove", "203.0.113.0/24")
        self.assertIn("No scope", self.run_cli("next", expect=1))

    def test_html_is_escaped(self):
        row = {"subject": "https://a.example.test/", "predicate": "server",
               "object": "<script>alert(1)</script>/1.0"}
        source = Path(self.tmp.name) / "x.jsonl"
        source.write_text(json.dumps(row))
        self.run_cli("import", "jsonl", str(source))
        target = Path(self.tmp.name) / "r.html"
        self.run_cli("report", "-o", str(target))
        self.assertNotIn("<script>", target.read_text())

    def test_missing_project(self):
        self.project = str(Path(self.tmp.name) / "nope")
        self.assertIn("no project", self.run_cli("claims", expect=2))


if __name__ == "__main__":
    unittest.main()
