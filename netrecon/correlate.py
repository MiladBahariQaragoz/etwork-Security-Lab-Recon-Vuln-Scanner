"""Correlation: merge Nmap- and Nuclei-derived findings into one Report.

Both tools frequently report the same CVE on the same host/port. We dedup on
(host, port, CVE-set) and, when two findings collide, keep the richer one:
prefer a known CVSS, then a non-empty remediation/description, and union their
CVE ids and references.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from netrecon.models import Finding, Host, Report
from netrecon.scoring import rank_findings, severity_counts, attack_surface_score


def _merge(a: Finding, b: Finding) -> Finding:
    """Combine two findings sharing a dedup key into one richer finding."""
    primary, secondary = (a, b)
    if a.cvss is None and b.cvss is not None:
        primary, secondary = b, a

    primary.cve = sorted(set(primary.cve) | set(secondary.cve))
    primary.reference = sorted(set(primary.reference) | set(secondary.reference))
    if not primary.remediation and secondary.remediation:
        primary.remediation = secondary.remediation
    # Keep the most informative description (the longer one usually carries the
    # human-readable detail, e.g. nuclei's writeup over a terse `vulners:` line).
    if len(secondary.description) > len(primary.description):
        primary.description = secondary.description
    if primary.cvss is None and secondary.cvss is not None:
        primary.cvss = secondary.cvss
    # Record that both tools saw it.
    if primary.source != secondary.source:
        primary.source = "+".join(sorted({primary.source, secondary.source}))
    return primary


def correlate(
    hosts: list[Host],
    findings: Iterable[Finding],
    target_subnet: str = "",
) -> Report:
    deduped: dict[tuple, Finding] = {}
    for f in findings:
        key = f.dedup_key()
        if key in deduped:
            deduped[key] = _merge(deduped[key], f)
        else:
            deduped[key] = f

    ranked = rank_findings(deduped.values())

    report = Report(
        target_subnet=target_subnet,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        hosts=hosts,
        findings=ranked,
    )
    report.summary = {
        "hosts_up": sum(1 for h in hosts if h.state == "up"),
        "open_ports": sum(len(h.open_ports()) for h in hosts),
        "total_findings": len(ranked),
        "severity": severity_counts(ranked),
        "attack_surface_score": attack_surface_score(report),
    }
    return report
