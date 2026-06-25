"""Command-line interface: `python -m netrecon <command>`.

Commands
  scan    Recon + vuln scan -> normalized JSON + ranked Markdown report.
          Runs nmap/nuclei live, or ingests saved output (--nmap-xml /
          --nuclei-jsonl) so the full pipeline works offline.
  report  Re-render Markdown from an existing findings JSON.
  harden  Generate a deny-by-default nftables ruleset from a report.
  diff    Compare before/after reports -> attack-surface reduction.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from netrecon import __version__
from netrecon.config import load_config
from netrecon.correlate import correlate
from netrecon.safety import ScopeError, assert_in_scope


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="netrecon",
        description="Recon/vuln-scan orchestrator for an isolated home lab (lab use only).",
    )
    parser.add_argument("--version", action="version", version=f"netrecon {__version__}")
    parser.add_argument("-c", "--config", help="path to netrecon.toml")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="run a recon/vuln scan and build a report")
    p_scan.add_argument("targets", nargs="*", help="lab IPs/CIDRs to scan")
    p_scan.add_argument("--nmap-xml", help="ingest an existing nmap -oX file instead of scanning")
    p_scan.add_argument("--nuclei-jsonl", help="ingest an existing nuclei -jsonl file")
    p_scan.add_argument("--no-nuclei", action="store_true", help="skip the nuclei stage")
    p_scan.add_argument("-o", "--out-dir", default="output", help="output directory")
    p_scan.add_argument("--name", default="report", help="base name for output files")
    p_scan.set_defaults(func=_cmd_scan)

    p_report = sub.add_parser("report", help="re-render Markdown from a findings JSON")
    p_report.add_argument("json", help="path to a findings JSON")
    p_report.add_argument("-o", "--out", help="output .md path (default: alongside json)")
    p_report.set_defaults(func=_cmd_report)

    p_harden = sub.add_parser("harden", help="generate an nftables ruleset from a report")
    p_harden.add_argument("json", help="path to a findings JSON")
    p_harden.add_argument("-o", "--out", default="output/lab-segment.nft", help="output .nft path")
    p_harden.set_defaults(func=_cmd_harden)

    p_diff = sub.add_parser("diff", help="attack-surface diff between two reports")
    p_diff.add_argument("before", help="before-hardening findings JSON")
    p_diff.add_argument("after", help="after-hardening findings JSON")
    p_diff.set_defaults(func=_cmd_diff)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ScopeError as exc:
        print(f"SCOPE ERROR: {exc}", file=sys.stderr)
        return 2


def _cmd_scan(args) -> int:
    from netrecon import nmap as nmap_mod
    from netrecon import nuclei as nuclei_mod
    from netrecon import report as report_mod

    cfg = load_config(args.config)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    subnet_label = ", ".join(cfg.subnets)

    findings = []

    # --- Nmap stage -------------------------------------------------------
    if args.nmap_xml:
        hosts, nmap_findings = nmap_mod.parse_nmap_xml(Path(args.nmap_xml))
    else:
        if not args.targets:
            print("error: provide targets to scan, or --nmap-xml to ingest", file=sys.stderr)
            return 1
        assert_in_scope(args.targets, cfg.subnets)
        xml_path = out_dir / f"{args.name}.nmap.xml"
        nmap_mod.run_nmap(
            args.targets, cfg.subnets, xml_path,
            nmap_bin=cfg.nmap_bin, extra_args=cfg.nmap_args,
        )
        hosts, nmap_findings = nmap_mod.parse_nmap_xml(xml_path)
    findings.extend(nmap_findings)

    # --- Nuclei stage -----------------------------------------------------
    if not args.no_nuclei:
        if args.nuclei_jsonl:
            findings.extend(nuclei_mod.parse_nuclei_jsonl(Path(args.nuclei_jsonl)))
        elif args.targets and not args.nmap_xml:
            try:
                jsonl_path = out_dir / f"{args.name}.nuclei.jsonl"
                nuclei_mod.run_nuclei(
                    args.targets, cfg.subnets, jsonl_path,
                    nuclei_bin=cfg.nuclei_bin, severity=cfg.nuclei_severity,
                )
                findings.extend(nuclei_mod.parse_nuclei_jsonl(jsonl_path))
            except nuclei_mod.NucleiNotFound as exc:
                print(f"warning: skipping nuclei ({exc})", file=sys.stderr)

    report = correlate(hosts, findings, target_subnet=subnet_label)
    json_path = report_mod.save_json(report, out_dir / f"{args.name}.json")
    md_path = report_mod.save_markdown(report, out_dir / f"{args.name}.md")

    s = report.summary
    print(f"Scanned {s['hosts_up']} host(s), {s['open_ports']} open port(s).")
    print(
        "Findings: "
        + ", ".join(f"{k}={v}" for k, v in s["severity"].items() if v)
        + f" (attack-surface score {s['attack_surface_score']})"
    )
    print(f"Wrote {json_path}")
    print(f"Wrote {md_path}")
    return 0


def _cmd_report(args) -> int:
    from netrecon import report as report_mod

    report = report_mod.load_json(args.json)
    out = Path(args.out) if args.out else Path(args.json).with_suffix(".md")
    report_mod.save_markdown(report, out)
    print(f"Wrote {out}")
    return 0


def _cmd_harden(args) -> int:
    from netrecon import report as report_mod
    from netrecon import firewall

    cfg = load_config(args.config)
    report = report_mod.load_json(args.json)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    firewall.save_nftables(report, cfg.allowed_services, args.out)
    blocked = firewall.blocked_ports(report, cfg.allowed_services)
    print(f"Wrote {args.out}")
    print(f"Intended-exposed services: {cfg.allowed_services}")
    print(f"Blocked discovered ports: {blocked or 'none'}")
    return 0


def _cmd_diff(args) -> int:
    from netrecon import report as report_mod
    from netrecon.scoring import surface_diff

    before = report_mod.load_json(args.before)
    after = report_mod.load_json(args.after)
    d = surface_diff(before, after)
    print("Attack-surface comparison (before -> after):")
    print(f"  Open ports:     {d['before_open_ports']} -> {d['after_open_ports']}")
    print(f"  Findings:       {d['before_findings']} -> {d['after_findings']}")
    print(f"  Surface score:  {d['before_score']} -> {d['after_score']}")
    print(f"  Reduction:      {d['reduction_pct']}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
