"""Report rendering and (de)serialization.

JSON is the machine-readable artifact (and the input to `diff`/`harden`);
Markdown is the human report. Both lead with the responsible-use scope line.
"""
from __future__ import annotations

import json
from pathlib import Path

from netrecon.models import Finding, Host, Port, Report, Service, SEVERITY_ORDER

_DISCLAIMER = (
    "> ⚠️ **Scope:** generated against an isolated, owner-operated lab only. "
    "Lab IPs may be sanitised. See `DISCLAIMER.md`."
)


# ---------------------------------------------------------------- serialization
def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


def save_json(report: Report, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(to_json(report), encoding="utf-8")
    return path


def load_json(path: str | Path) -> Report:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return _report_from_dict(data)


def _report_from_dict(data: dict) -> Report:
    hosts = []
    for h in data.get("hosts", []):
        ports = []
        for p in h.get("ports", []):
            svc = Service(**(p.get("service") or {}))
            ports.append(
                Port(
                    port=p["port"],
                    protocol=p.get("protocol", "tcp"),
                    state=p.get("state", "open"),
                    service=svc,
                )
            )
        hosts.append(
            Host(
                ip=h["ip"],
                hostname=h.get("hostname", ""),
                state=h.get("state", "up"),
                ports=ports,
            )
        )
    findings = [Finding(**f) for f in data.get("findings", [])]
    return Report(
        target_subnet=data.get("target_subnet", ""),
        generated_at=data.get("generated_at", ""),
        hosts=hosts,
        findings=findings,
        summary=data.get("summary", {}),
    )


# -------------------------------------------------------------------- markdown
def to_markdown(report: Report) -> str:
    s = report.summary or {}
    sev = s.get("severity", {})
    lines: list[str] = []
    lines.append("# Vulnerability Assessment Report")
    lines.append("")
    lines.append(_DISCLAIMER)
    lines.append("")
    lines.append(f"- **Target subnet:** `{report.target_subnet or 'n/a'}`")
    lines.append(f"- **Generated:** {report.generated_at}")
    lines.append(f"- **Hosts up:** {s.get('hosts_up', len(report.hosts))}")
    lines.append(f"- **Open ports:** {s.get('open_ports', '?')}")
    lines.append(f"- **Findings:** {s.get('total_findings', len(report.findings))}")
    lines.append(f"- **Attack-surface score:** {s.get('attack_surface_score', '?')}")
    lines.append("")

    # Severity summary table.
    lines.append("## Severity summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for level in SEVERITY_ORDER:
        if sev.get(level):
            lines.append(f"| {level.capitalize()} | {sev[level]} |")
    lines.append("")

    # Hosts / open services.
    lines.append("## Hosts & exposed services")
    lines.append("")
    for h in report.hosts:
        name = f" ({h.hostname})" if h.hostname else ""
        lines.append(f"### {h.ip}{name} — {h.state}")
        open_ports = h.open_ports()
        if not open_ports:
            lines.append("")
            lines.append("_No open ports._")
            lines.append("")
            continue
        lines.append("")
        lines.append("| Port | Proto | Service | Version |")
        lines.append("|---|---|---|---|")
        for p in open_ports:
            lines.append(
                f"| {p.port} | {p.protocol} | {p.service.name or '?'} | "
                f"{p.service.label()} |"
            )
        lines.append("")

    # Ranked findings.
    lines.append("## Findings (ranked by severity / CVSS)")
    lines.append("")
    if not report.findings:
        lines.append("_No findings._")
        return "\n".join(lines) + "\n"

    for i, f in enumerate(report.findings, 1):
        cvss = f"{f.cvss:.1f}" if f.cvss is not None else "—"
        where = f"{f.host}:{f.port}" if f.port else f.host
        cve = ", ".join(f.cve) if f.cve else "—"
        lines.append(
            f"### {i}. [{f.severity.upper()}] {f.title} — `{where}`"
        )
        lines.append("")
        lines.append(f"- **CVSS:** {cvss} · **CVE:** {cve} · **Source:** {f.source}")
        if f.description:
            lines.append(f"- **Detail:** {f.description}")
        if f.remediation:
            lines.append(f"- **Remediation:** {f.remediation}")
        if f.reference:
            refs = " ".join(f"<{r}>" for r in f.reference[:4])
            lines.append(f"- **References:** {refs}")
        lines.append("")

    return "\n".join(lines) + "\n"


def save_markdown(report: Report, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(to_markdown(report), encoding="utf-8")
    return path
