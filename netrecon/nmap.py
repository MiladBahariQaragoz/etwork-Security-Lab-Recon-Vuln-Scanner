"""Nmap orchestration: run the scan (scope-checked) and parse its XML.

The parser is the important, testable half — it turns Nmap's XML into the
normalized model and lifts NSE `vuln`-category script output (incl. the
`vulners` CVE/CVSS tables) into Findings. The runner simply shells out to the
`nmap` binary with `-oX`; if nmap isn't installed the pipeline still works by
parsing previously-saved XML.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable

from netrecon.models import Finding, Host, Port, Service
from netrecon.safety import assert_in_scope

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


class NmapNotFound(RuntimeError):
    pass


def run_nmap(
    targets: Iterable[str],
    subnets: Iterable[str],
    out_xml: str | Path,
    nmap_bin: str = "nmap",
    extra_args: Iterable[str] | None = None,
) -> Path:
    """Run nmap against scope-checked targets, writing XML to *out_xml*.

    Raises ScopeError (from assert_in_scope) before spawning anything if any
    target is out of scope, and NmapNotFound if the binary is missing.
    """
    targets = list(targets)
    assert_in_scope(targets, subnets)
    if shutil.which(nmap_bin) is None:
        raise NmapNotFound(
            f"{nmap_bin!r} not found on PATH. Install nmap, or run the pipeline "
            "against a saved XML file (--nmap-xml)."
        )
    out_xml = Path(out_xml)
    args = [nmap_bin, *(extra_args or []), "-oX", str(out_xml), *targets]
    subprocess.run(args, check=True)
    return out_xml


def parse_nmap_xml(source: str | Path) -> tuple[list[Host], list[Finding]]:
    """Parse Nmap XML (file path or raw string) into hosts + findings."""
    root = _load(source)
    hosts: list[Host] = []
    findings: list[Finding] = []

    for host_el in root.findall("host"):
        status = host_el.find("status")
        state = status.get("state", "up") if status is not None else "up"

        ip = ""
        for addr in host_el.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr", "")
                break
        if not ip:
            continue

        hostname = ""
        hn = host_el.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name", "")

        host = Host(ip=ip, hostname=hostname, state=state)

        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                port = _parse_port(port_el)
                host.ports.append(port)
                for script_el in port_el.findall("script"):
                    findings.extend(_findings_from_script(ip, port.port, script_el))

        # Host-level scripts (e.g. smb-vuln-ms08-067).
        hostscript = host_el.find("hostscript")
        if hostscript is not None:
            for script_el in hostscript.findall("script"):
                findings.extend(_findings_from_script(ip, None, script_el))

        hosts.append(host)

    return hosts, findings


def _load(source: str | Path) -> ET.Element:
    if isinstance(source, Path) or (isinstance(source, str) and "<" not in source):
        return ET.parse(str(source)).getroot()
    return ET.fromstring(source)


def _parse_port(port_el: ET.Element) -> Port:
    portid = int(port_el.get("portid", "0"))
    protocol = port_el.get("protocol", "tcp")
    state_el = port_el.find("state")
    state = state_el.get("state", "unknown") if state_el is not None else "unknown"

    svc = Service()
    svc_el = port_el.find("service")
    if svc_el is not None:
        svc.name = svc_el.get("name", "")
        svc.product = svc_el.get("product", "")
        svc.version = svc_el.get("version", "")
        svc.extrainfo = svc_el.get("extrainfo", "")
        svc.cpe = [c.text for c in svc_el.findall("cpe") if c.text]
    return Port(port=portid, protocol=protocol, state=state, service=svc)


def _findings_from_script(ip: str, port: int | None, script_el: ET.Element) -> list[Finding]:
    """Turn one NSE <script> element into zero or more findings.

    Two shapes are handled:
      * `vulners` — structured CVE/CVSS tables (one finding per CVE).
      * other vuln scripts — a single finding if the output says VULNERABLE,
        with any CVE ids and severity heuristically extracted.
    """
    script_id = script_el.get("id", "")
    output = script_el.get("output", "") or ""

    if script_id == "vulners":
        return _findings_from_vulners(ip, port, script_el)

    # Generic vuln-script handling.
    is_vuln = "VULNERABLE" in output.upper() or script_el.find(".//*[@key='state']") is not None
    looks_vuln = script_id.startswith("vuln") or "-vuln-" in script_id or "vuln" in script_id
    if not (is_vuln and looks_vuln):
        return []

    cves = sorted(set(m.upper() for m in _CVE_RE.findall(output)))
    title = script_id
    first_line = output.strip().splitlines()[0].strip() if output.strip() else script_id
    return [
        Finding(
            host=ip,
            port=port,
            title=title,
            source="nmap-nse",
            severity="high" if "VULNERABLE" in output.upper() else "unknown",
            cve=cves,
            description=first_line,
            matched_at=f"{ip}:{port}" if port else ip,
        )
    ]


def _findings_from_vulners(ip: str, port: int | None, script_el: ET.Element) -> list[Finding]:
    findings: list[Finding] = []
    # vulners nests: <table key=cpe><table><elem key=id/cvss/type/.../></table></table>
    for entry in script_el.findall(".//table/table"):
        elems = {e.get("key"): (e.text or "") for e in entry.findall("elem")}
        cve_id = elems.get("id", "")
        if not cve_id:
            continue
        try:
            cvss = float(elems["cvss"]) if elems.get("cvss") else None
        except ValueError:
            cvss = None
        findings.append(
            Finding(
                host=ip,
                port=port,
                title=cve_id,
                source="nmap-nse",
                severity="unknown",  # scoring derives this from cvss
                cvss=cvss,
                cve=[cve_id.upper()],
                description=f"vulners: {cve_id}"
                + (f" (CVSS {cvss})" if cvss is not None else ""),
                reference=[f"https://vulners.com/cve/{cve_id}"],
                matched_at=f"{ip}:{port}" if port else ip,
            )
        )
    return findings
