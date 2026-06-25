"""Segmentation stage: turn a report into a deny-by-default nftables ruleset.

Given the open ports the scan discovered and the small set of services that are
*intended* to stay exposed (config `firewall.allowed_services`), generate an
nftables ruleset that blocks every other discovered service — i.e. closes the
attack paths the scanner found. Re-scanning behind these rules yields the
"after" report for the before/after attack-surface comparison.
"""
from __future__ import annotations

from typing import Iterable

from netrecon.models import Report


def discovered_ports(report: Report) -> list[int]:
    ports = {p.port for h in report.hosts for p in h.open_ports() if p.protocol == "tcp"}
    return sorted(ports)


def blocked_ports(report: Report, allowed_services: Iterable[int]) -> list[int]:
    allowed = set(allowed_services)
    return [p for p in discovered_ports(report) if p not in allowed]


def generate_nftables(report: Report, allowed_services: Iterable[int]) -> str:
    """Render a deny-by-default nftables ruleset for the lab segment.

    Allows established/related + loopback, permits the intended services, then
    drops everything else and logs it. Applied to the to-be-hardened segment.
    """
    allowed = sorted(set(allowed_services))
    blocked = blocked_ports(report, allowed)
    allow_line = (
        f"tcp dport {{ {', '.join(str(p) for p in allowed)} }} accept"
        if allowed
        else "# (no services intentionally exposed)"
    )

    blocked_comment = (
        ", ".join(str(p) for p in blocked) if blocked else "none discovered"
    )

    return f"""#!/usr/sbin/nft -f
# netrecon — generated lab segmentation ruleset (deny-by-default).
# Intended exposed services: {allowed or 'none'}
# Discovered services now blocked: {blocked_comment}
#
# Apply on the to-be-hardened segment, then re-scan to measure attack-surface
# reduction. LAB USE ONLY — see DISCLAIMER.md.

flush ruleset

table inet filter {{
    chain input {{
        type filter hook input priority 0; policy drop;

        # Stateful baseline.
        ct state established,related accept
        ct state invalid drop
        iif "lo" accept
        ip protocol icmp accept

        # Intentionally exposed services.
        {allow_line}

        # Everything else (incl. the discovered vulnerable services) is dropped
        # by the default policy. Log first for visibility.
        limit rate 5/minute log prefix "[netrecon-drop] " counter
    }}

    chain forward {{
        type filter hook forward priority 0; policy drop;
    }}

    chain output {{
        type filter hook output priority 0; policy accept;
    }}
}}
"""


def save_nftables(report: Report, allowed_services: Iterable[int], path) -> str:
    from pathlib import Path

    ruleset = generate_nftables(report, allowed_services)
    Path(path).write_text(ruleset, encoding="utf-8")
    return ruleset
