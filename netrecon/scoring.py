"""CVSS / severity scoring and attack-surface metrics.

Findings arrive with mixed metadata: some carry a CVSS base score, some only a
qualitative severity label, some neither. This module normalizes that into a
single severity, provides a stable ranking key, and computes an attack-surface
score used for the before/after segmentation comparison.
"""
from __future__ import annotations

from typing import Iterable

from netrecon.models import Finding, Report, SEVERITY_ORDER

# CVSS v3 base-score band -> qualitative severity (FIRST.org rating scale).
_CVSS_BANDS = [
    (9.0, "critical"),
    (7.0, "high"),
    (4.0, "medium"),
    (0.1, "low"),
    (0.0, "info"),
]

# Weight per severity for the attack-surface score.
_SEVERITY_WEIGHT = {
    "critical": 10.0,
    "high": 6.0,
    "medium": 3.0,
    "low": 1.0,
    "info": 0.2,
    "unknown": 0.5,
}


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "unknown"
    for threshold, label in _CVSS_BANDS:
        if score >= threshold:
            return label
    return "info"


def normalize_severity(finding: Finding) -> str:
    """Best-effort single severity for a finding.

    Prefer an explicit CVSS-derived band; fall back to the tool's own label;
    finally 'unknown'.
    """
    if finding.cvss is not None:
        return severity_from_cvss(finding.cvss)
    label = (finding.severity or "").strip().lower()
    if label in SEVERITY_ORDER:
        return label
    return "unknown"


def rank_key(finding: Finding) -> tuple:
    """Sort key: severity rank, then CVSS desc, then host/port for stability."""
    sev = normalize_severity(finding)
    sev_rank = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
    cvss = finding.cvss if finding.cvss is not None else -1.0
    return (sev_rank, -cvss, finding.host, finding.port or 0)


def rank_findings(findings: Iterable[Finding]) -> list[Finding]:
    # Apply normalized severity in-place so downstream consumers agree.
    out = list(findings)
    for f in out:
        f.severity = normalize_severity(f)
    return sorted(out, key=rank_key)


def severity_counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[normalize_severity(f)] += 1
    return counts


def attack_surface_score(report: Report) -> float:
    """A single number summarising exposure.

    Open ports contribute a small base cost (reachable service = surface),
    plus the severity-weighted cost of every finding on a still-open port.
    Lower is better; used to quantify before/after segmentation impact.
    """
    open_ports = {(h.ip, p.port) for h in report.hosts for p in h.open_ports()}
    score = 1.0 * len(open_ports)
    for f in report.findings:
        # A finding only counts toward live surface if its port is still open
        # (or it's a host-level finding with no port).
        if f.port is None or (f.host, f.port) in open_ports:
            score += _SEVERITY_WEIGHT.get(normalize_severity(f), 0.5)
    return round(score, 2)


def surface_diff(before: Report, after: Report) -> dict:
    b = attack_surface_score(before)
    a = attack_surface_score(after)
    reduction = (b - a) / b * 100 if b > 0 else 0.0
    b_ports = sum(len(h.open_ports()) for h in before.hosts)
    a_ports = sum(len(h.open_ports()) for h in after.hosts)
    return {
        "before_score": b,
        "after_score": a,
        "reduction_pct": round(reduction, 1),
        "before_open_ports": b_ports,
        "after_open_ports": a_ports,
        "before_findings": len(before.findings),
        "after_findings": len(after.findings),
    }
