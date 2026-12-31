"""Default `dig` output, one or many queries in the same file."""
import re

from .. import normalize
from . import Capture, ParseError

_STATUS = re.compile(r"->>HEADER<<-.*status: (\w+)")
_QUESTION = re.compile(r"^;(\S+)\s+IN\s+(\S+)", re.M)
_RECORD = re.compile(r"^([^;\s]\S*)\s+\d+\s+IN\s+(A|AAAA|CNAME)\s+(\S+)", re.M)


def parse(raw, *, at=None, **_):
    body = raw.decode("utf-8", "replace")
    blocks = re.split(r"(?=;; ->>HEADER<<-)", body)[1:]
    if not blocks:
        raise ParseError("no dig response header found (run dig without +short)")
    cap = Capture("dig", at)
    for block in blocks:
        _response(cap, block)
    return cap


def _response(cap, block):
    status = _STATUS.search(block)
    question = _QUESTION.search(block)
    if not status or not question:
        cap.warnings.append("skipped a response without status or question")
        return
    status, qtype = status.group(1), question.group(2)
    if status not in ("NOERROR", "NXDOMAIN") or qtype not in ("A", "AAAA", "CNAME"):
        # SERVFAIL, REFUSED and friends say nothing about what exists
        cap.warnings.append(f"ignored {qtype} response with status {status}")
        return
    try:
        qname = normalize.hostname(question.group(1))
    except ValueError:
        cap.warnings.append("skipped a malformed query name")
        return

    answer = block.split(";; ANSWER SECTION:")[1].split("\n\n")[0] \
        if ";; ANSWER SECTION:" in block else ""
    aliases, addresses = {}, []
    for owner, rtype, value in _RECORD.findall(answer):
        try:
            if rtype == "CNAME":
                aliases[normalize.hostname(owner)] = normalize.hostname(value)
            else:
                addresses.append(normalize.ip(value))
        except ValueError:
            cap.warnings.append("skipped a malformed record")

    final, chain = qname, {qname}
    while final in aliases and aliases[final] not in chain:
        cap.saw(final, "cname", aliases[final], "dig")
        cap.examined(final, "cname", "*", "dig")
        final = aliases[final]
        chain.add(final)
    cap.examined(qname, "cname", "*", "dig")

    # the response code describes the last name in the CNAME chain, not the query
    cap.examined(final, "nxdomain", "*", "dig")
    if status == "NXDOMAIN":
        cap.saw(final, "nxdomain", "yes", "dig")

    if qtype in ("A", "AAAA"):
        cap.examined(qname, "resolves", qtype, "dig")
        for address in addresses:
            cap.saw(qname, "resolves", address, "dig")
