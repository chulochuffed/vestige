import json
import unittest

from vestige import collectors, config, engine, normalize, scope
from vestige.collectors import ParseError, dig, generic, http, nmap, x509


def nmap_xml(ports, extra="", services="1-100", status="up"):
    return f"""<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun start="1000">
<scaninfo type="syn" protocol="tcp" services="{services}"/>
<host><status state="{status}"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports>{extra}{ports}</ports></host></nmaprun>""".encode()


def port(number, state):
    return f'<port protocol="tcp" portid="{number}"><state state="{state}"/></port>'


def selectors(cap, predicate):
    return [c[2] for c in cap.coverage if c[1] == predicate]


class NmapTests(unittest.TestCase):
    def test_ranges_round_trip(self):
        self.assertEqual(nmap.compress(nmap.expand("1-3,5,7-8")), "1-3,5,7-8")

    def test_all_closed_extraports_count_as_examined(self):
        cap = nmap.parse(nmap_xml(port(22, "open"), '<extraports state="closed" count="99"/>'))
        self.assertEqual(selectors(cap, "port"), ["tcp:1-100"])
        self.assertIn(("192.0.2.10", "port", "tcp/22", "nmap-syn"), cap.observations)

    def test_filtered_ports_are_not_evidence_of_closure(self):
        extra = '<extraports state="filtered" count="98"/>'
        cap = nmap.parse(nmap_xml(port(22, "open") + port(23, "closed"), extra))
        self.assertEqual(selectors(cap, "port"), ["tcp:22-23"])
        self.assertTrue(cap.warnings)

    def test_listed_port_lists_in_extrareasons_are_used(self):
        extra = ('<extraports state="filtered" count="90"/><extraports state="closed" count="9">'
                 '<extrareasons proto="tcp" ports="1-9"/></extraports>')
        cap = nmap.parse(nmap_xml(port(22, "open"), extra))
        self.assertEqual(selectors(cap, "port"), ["tcp:1-9,22"])

    def test_explicit_filtered_port_is_excluded(self):
        cap = nmap.parse(nmap_xml(port(5, "filtered"), '<extraports state="closed" count="99"/>'))
        self.assertEqual(selectors(cap, "port"), ["tcp:1-4,6-100"])

    def test_down_host_gives_nothing(self):
        cap = nmap.parse(nmap_xml(port(22, "open"), status="down"))
        self.assertEqual((cap.observations, cap.coverage), ([], []))

    def test_rejects_entities_truncation_and_other_xml(self):
        for raw in (b'<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>', b"<nmaprun><host>", b"<html/>"):
            with self.assertRaises(ParseError):
                nmap.parse(raw)


def dig_block(status, qname, qtype, answers=""):
    section = f";; ANSWER SECTION:\n{answers}\n\n" if answers else ""
    return (f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1\n\n"
            f";; QUESTION SECTION:\n;{qname}.\t\tIN\t{qtype}\n\n{section}")


class DigTests(unittest.TestCase):
    def test_nxdomain_belongs_to_the_cname_target(self):
        raw = dig_block("NXDOMAIN", "old.example.test", "A",
                        "old.example.test.\t60\tIN\tCNAME\tgone.example.net.").encode()
        cap = dig.parse(raw)
        self.assertIn(("gone.example.net", "nxdomain", "yes", "dig"), cap.observations)
        self.assertNotIn(("old.example.test", "nxdomain", "yes", "dig"), cap.observations)

    def test_servfail_is_not_evidence(self):
        cap = dig.parse(dig_block("SERVFAIL", "a.example.test", "A").encode())
        self.assertEqual((cap.observations, cap.coverage), ([], []))

    def test_short_output_is_rejected(self):
        with self.assertRaises(ParseError):
            dig.parse(b"192.0.2.1\n")


class HttpTests(unittest.TestCase):
    URL = "https://app.example.test/"

    def test_error_response_gives_no_coverage(self):
        cap = http.parse(b"HTTP/1.1 503 Down\r\nServer: x\r\n\r\n", url=self.URL)
        self.assertEqual(cap.coverage, [])

    def test_last_hop_wins_and_cookie_flags(self):
        raw = (b"HTTP/1.1 301 Moved\r\nServer: old\r\n\r\nHTTP/2 200\r\n"
               b"set-cookie: sid=1; HttpOnly\r\n\r\n")
        cap = http.parse(raw, url=self.URL)
        self.assertEqual([o[1:3] for o in cap.observations], [("cookie-no-secure", "sid")])

    def test_url_is_required(self):
        with self.assertRaises(ParseError):
            http.parse(b"HTTP/1.1 200 OK\r\n\r\n")


class OtherInputTests(unittest.TestCase):
    def test_x509_needs_fingerprint(self):
        with self.assertRaises(ParseError):
            x509.parse(b"subject=CN = a\n", endpoint="a.example.test:443")

    def test_jsonl_absence_only_covers_that_value(self):
        row = {"subject": "192.0.2.1", "predicate": "port", "object": "tcp/80", "present": False}
        cap = generic.parse_jsonl(json.dumps(row).encode(), methods=config.DEFAULTS["methods"])
        self.assertEqual(selectors(cap, "port"), ["tcp:80"])
        self.assertEqual(cap.observations, [])

    def test_jsonl_errors_carry_line_numbers(self):
        with self.assertRaisesRegex(ParseError, "line 1"):
            generic.parse_jsonl(b"[1,2]\n", methods=config.DEFAULTS["methods"])

    def test_jsonl_rejects_rows_that_would_break_later_commands(self):
        methods = config.DEFAULTS["methods"]
        for subject, predicate, obj in (
                ("192.0.2.1", "tls", "TLSv1.0"),
                ("a.example.test:443", "cert-expires", "soon"),
                ("a.example.test", "header", "server"),
                ("192.0.2.1", "port", "tcp/70000")):
            row = {"subject": subject, "predicate": predicate, "object": obj}
            with self.assertRaises(ParseError, msg=row):
                generic.parse_jsonl(json.dumps(row).encode(), methods=methods)

    def test_nmap_port_without_number_is_a_parse_error(self):
        with self.assertRaises(ParseError):
            nmap.parse(nmap_xml('<port protocol="tcp"/>'))

    def test_hostile_names_are_dropped(self):
        cap = generic.parse_names(b"ok.example.test\n$(reboot).test\n-oN.test\n")
        self.assertEqual([o[0] for o in cap.observations], ["ok.example.test"])
        self.assertEqual(len(cap.warnings), 2)

    def test_normalisation(self):
        self.assertEqual(normalize.url("HTTPS://App.Example.Test:443"), "https://app.example.test/")
        self.assertEqual(normalize.subject("[2001:db8::1]:443"), "[2001:db8::1]:443")
        self.assertEqual(normalize.text("a\x1b[31mb"), "a[31mb")
        for bad in ("http://a.test/;id", "a b", "ftp://a.test/"):
            with self.assertRaises(ValueError):
                normalize.subject(bad)

    def test_digest_depends_on_context(self):
        self.assertNotEqual(collectors.fingerprint(b"x", "a"), collectors.fingerprint(b"x", "b"))

    def test_selectors(self):
        self.assertTrue(engine.covers("tcp:1-10", "port", "tcp/5", {}))
        self.assertFalse(engine.covers("tcp:1-10", "port", "udp/5", {}))
        self.assertTrue(engine.covers("closed tcp:80", "service", "tcp/80 nginx 1", {}))
        self.assertFalse(engine.covers("A", "resolves", "2001:db8::1", {}))

    def test_scope_exclusion_wins(self):
        rules = scope.Scope([("net", "192.0.2.0/24", 0), ("domain", "example.test", 0),
                             ("domain", "hr.example.test", 1)])
        self.assertTrue(rules.allows("192.0.2.9:443"))
        self.assertTrue(rules.allows("https://www.example.test/"))
        self.assertFalse(rules.allows("hr.example.test"))
        self.assertFalse(rules.allows("badexample.test"))


if __name__ == "__main__":
    unittest.main()
