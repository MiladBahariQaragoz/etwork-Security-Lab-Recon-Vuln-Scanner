"""Normalized data model shared across the pipeline.

Everything the scanner discovers is reduced to these dataclasses so the report
and firewall stages never need to know whether a finding came from Nmap's NSE
scripts or from Nuclei.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Optional


# Severity ordering, highest first. "unknown" sorts last.
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]


@dataclass
class Service:
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    cpe: list[str] = field(default_factory=list)

    def label(self) -> str:
        parts = [p for p in (self.product, self.version) if p]
        base = " ".join(parts) if parts else self.name
        return base or "unknown"


@dataclass
class Port:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: Service = field(default_factory=Service)


@dataclass
class Host:
    ip: str
    hostname: str = ""
    state: str = "up"
    ports: list[Port] = field(default_factory=list)

    def open_ports(self) -> list[Port]:
        return [p for p in self.ports if p.state == "open"]


@dataclass
class Finding:
    """One vulnerability/observation about a host (and usually a port)."""
    host: str
    title: str
    source: str                       # "nmap-nse" | "nuclei" | ...
    severity: str = "unknown"         # one of SEVERITY_ORDER
    port: Optional[int] = None
    cvss: Optional[float] = None
    cve: list[str] = field(default_factory=list)
    description: str = ""
    remediation: str = ""
    reference: list[str] = field(default_factory=list)
    matched_at: str = ""

    def dedup_key(self) -> tuple:
        """Identity used to merge the same issue seen by two tools."""
        cve = tuple(sorted(self.cve))
        return (self.host, self.port, cve or self.title.strip().lower())


@dataclass
class Report:
    target_subnet: str
    generated_at: str
    hosts: list[Host] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
