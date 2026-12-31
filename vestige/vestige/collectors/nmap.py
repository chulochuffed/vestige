"""Nmap XML (-oX).

The point of this parser is the coverage it derives: which ports on which host
actually gave a definite answer. A port that was filtered, or never probed, is
not evidence that it is closed.
"""
import re
import xml.etree.ElementTree as ET

from .. import normalize
from . import Capture, ParseError

SCAN_METHODS = {"syn": "nmap-syn", "connect": "nmap-connect", "udp": "nmap-udp"}


def expand(spec):
    ports = set()
    for chunk in filter(None, spec.split(",")):
        low, _, high = chunk.partition("-")
        low, high = int(low), int(high or low)
        if not 0 <= low <= high <= 65535:
            raise ParseError(f"bad port range {chunk}")
        ports.update(range(low, high + 1))
    return ports


def compress(ports):
    out, ordered = [], sorted(ports)
    start = prev = None
    for port in ordered + [None]:
        if start is None:
            start = prev = port
        elif port is not None and port == prev + 1:
            prev = port
        else:
            out.append(str(start) if start == prev else f"{start}-{prev}")
            start = prev = port
    return ",".join(out)


def parse(raw, *, at=None, **_):
    if re.search(rb"<!ENTITY", raw, re.I):
        raise ParseError("XML entity declarations are not accepted")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ParseError(f"invalid XML (interrupted scan?): {exc}") from None
    if root.tag != "nmaprun":
        raise ParseError("not an Nmap XML file")

    finished = root.find("runstats/finished")
    stamp = finished.get("time") if finished is not None else root.get("start")
    if at is None and stamp is None:
        raise ParseError("no timestamp in file, pass --at")
    cap = Capture("nmap", at if at is not None else float(stamp))

    scans = {}
    for info in root.findall("scaninfo"):
        method = SCAN_METHODS.get(info.get("type"))
        if method is None:
            cap.warnings.append(f"scan type {info.get('type')!r} ignored")
            continue
        scans[info.get("protocol")] = (method, expand(info.get("services", "")))

    try:
        for node in root.findall("host"):
            _host(cap, node, scans)
    except (TypeError, AttributeError) as exc:
        raise ParseError(f"incomplete host or port element: {exc}") from None
    return cap


def _host(cap, node, scans):
    status = node.find("status")
    if status is None or status.get("state") != "up":
        return
    addresses = [a.get("addr") for a in node.findall("address")
                 if a.get("addrtype") in ("ipv4", "ipv6")]
    if not addresses:
        return
    addr = normalize.ip(addresses[0])

    for name in node.findall("hostnames/hostname"):
        if name.get("type") == "user":
            try:
                cap.saw(normalize.hostname(name.get("name")), "listed", "yes", "name-list")
            except ValueError:
                cap.warnings.append("skipped a malformed hostname")

    listed = {}
    for port in node.findall("ports/port"):
        key = (port.get("protocol"), int(port.get("portid")))
        listed[key] = port.find("state").get("state")

    for proto, (method, requested) in scans.items():
        closed = {p for (pr, p), state in listed.items()
                  if pr == proto and state == "closed"}
        answered = {p for (pr, p), state in listed.items()
                    if pr == proto and state == "open"}
        unusable = {p for (pr, p), state in listed.items()
                    if pr == proto and state not in ("open", "closed")}
        unlisted = requested - {p for (pr, p) in listed if pr == proto}
        closed |= _collapsed_closed(cap, node, proto, unlisted, addr)
        answered = (answered | closed) - unusable
        if closed:
            # nothing can be running behind a closed port
            cap.examined(addr, "service", f"closed {proto}:{compress(closed)}", method)
        if answered:
            cap.examined(addr, "port", f"{proto}:{compress(answered)}", method)

    for port in node.findall("ports/port"):
        _open_port(cap, addr, port, scans)


def _collapsed_closed(cap, node, proto, unlisted, addr):
    """Ports nmap folded into <extraports> that can safely be called closed."""
    groups = node.findall("ports/extraports")
    if not groups or not unlisted:
        return set()
    if all(g.get("state") == "closed" for g in groups):
        return unlisted
    closed = set()
    for group in groups:
        if group.get("state") != "closed":
            continue
        for reason in group.findall("extrareasons"):
            if reason.get("proto", proto) == proto and reason.get("ports"):
                closed |= expand(reason.get("ports"))
    hidden = len(unlisted - closed)
    if hidden:
        cap.warnings.append(f"{addr}: {hidden} {proto} ports without a definite answer")
    return closed & unlisted


def _open_port(cap, addr, port, scans):
    proto, number = port.get("protocol"), int(port.get("portid"))
    if port.find("state").get("state") != "open" or proto not in scans:
        return
    key = f"{proto}/{number}"
    cap.saw(addr, "port", key, scans[proto][0])

    service = port.find("service")
    if service is not None and service.get("method") == "probed" and service.get("product"):
        banner = f"{service.get('product')} {service.get('version', '')}"
        cap.saw(addr, "service", f"{key} {normalize.text(banner, 100)}", "nmap-sv")
        cap.examined(addr, "service", key, "nmap-sv")

    for script in port.findall("script"):
        if script.get("id") != "ssl-enum-ciphers":
            continue
        versions = [t.get("key") for t in script.findall("table")
                    if (t.get("key") or "").startswith(("TLSv", "SSLv"))]
        if versions:
            target = normalize.endpoint(addr, number)
            cap.examined(target, "tls", "*", "nmap-tls")
            for version in versions:
                cap.saw(target, "tls", normalize.text(version, 10), "nmap-tls")
