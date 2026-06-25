"""Scope guard — the project's hard safety boundary.

Only scan hosts you own inside your isolated lab. Every scan target is checked
against an allow-list of lab subnets *before* any scanner is invoked; anything
outside raises ScopeError and the run aborts. This makes "only scan your own
lab" an enforced invariant, not just a README promise.
"""
from __future__ import annotations

import ipaddress
from typing import Iterable


class ScopeError(Exception):
    """Raised when a target falls outside the configured lab subnets."""


def _networks(subnets: Iterable[str]) -> list[ipaddress._BaseNetwork]:
    nets = []
    for s in subnets:
        s = s.strip()
        if not s:
            continue
        nets.append(ipaddress.ip_network(s, strict=False))
    return nets


def _expand_target(target: str) -> list[ipaddress._BaseAddress]:
    """Turn a scan target into the addresses it covers.

    Supports single IPs and CIDR ranges. Hostnames cannot be range-checked
    safely (they resolve at scan time), so they are rejected here — the lab is
    addressed by IP on purpose.
    """
    target = target.strip()
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ScopeError(
            f"target {target!r} is not an IP/CIDR; scan the lab by IP, not hostname"
        ) from exc
    # For a /32 (or huge ranges) just return network + broadcast as bounds check;
    # checking every address in a large CIDR is wasteful, so we bound-check below.
    return [net.network_address, net.broadcast_address]


def is_in_scope(target: str, subnets: Iterable[str]) -> bool:
    nets = _networks(subnets)
    if not nets:
        return False
    try:
        tnet = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError:
        return False
    return any(tnet.subnet_of(n) for n in nets if tnet.version == n.version)


def assert_in_scope(targets: Iterable[str], subnets: Iterable[str]) -> None:
    """Raise ScopeError unless *every* target is fully inside an allowed subnet."""
    nets = _networks(subnets)
    if not nets:
        raise ScopeError(
            "no lab subnets configured — refusing to scan. Set lab.subnets in netrecon.toml"
        )
    bad = [t for t in targets if not is_in_scope(t, subnets)]
    if bad:
        allowed = ", ".join(str(n) for n in nets)
        raise ScopeError(
            "out-of-scope target(s): "
            + ", ".join(bad)
            + f". Allowed lab subnets: {allowed}. "
            "Only scan hosts you own (see DISCLAIMER.md)."
        )
