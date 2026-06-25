"""Configuration loading (TOML, stdlib only).

A config file pins down the lab subnets (the scope allow-list) and default
scanner arguments. Defaults are deliberately conservative.
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CONFIG_NAMES = ["netrecon.toml"]


@dataclass
class Config:
    # Scope allow-list. Empty by default so an unconfigured run is forced to fail
    # closed rather than scan something by accident.
    subnets: list[str] = field(default_factory=list)
    # Default nmap arguments (service/version detection + default+vuln NSE scripts).
    nmap_args: list[str] = field(
        default_factory=lambda: ["-sV", "-sC", "--script", "vuln"]
    )
    nmap_bin: str = "nmap"
    nuclei_bin: str = "nuclei"
    nuclei_severity: list[str] = field(
        default_factory=lambda: ["critical", "high", "medium", "low"]
    )
    # nftables: services that are legitimately exposed after hardening.
    allowed_services: list[int] = field(default_factory=lambda: [22])


def load_config(path: str | Path | None = None) -> Config:
    cfg_path = _resolve_path(path)
    cfg = Config()
    if cfg_path is None or not cfg_path.exists():
        return cfg
    data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))

    lab = data.get("lab", {})
    cfg.subnets = list(lab.get("subnets", cfg.subnets))

    scan = data.get("scan", {})
    cfg.nmap_args = list(scan.get("nmap_args", cfg.nmap_args))
    cfg.nmap_bin = scan.get("nmap_bin", cfg.nmap_bin)
    cfg.nuclei_bin = scan.get("nuclei_bin", cfg.nuclei_bin)
    cfg.nuclei_severity = list(scan.get("nuclei_severity", cfg.nuclei_severity))

    fw = data.get("firewall", {})
    cfg.allowed_services = list(fw.get("allowed_services", cfg.allowed_services))
    return cfg


def _resolve_path(path: str | Path | None) -> Path | None:
    if path is not None:
        return Path(path)
    for name in DEFAULT_CONFIG_NAMES:
        p = Path.cwd() / name
        if p.exists():
            return p
    return None
