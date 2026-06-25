"""Nuclei orchestration: run it (scope-checked) and parse its JSONL output.

Nuclei emits one JSON object per line (`-jsonl`). Each carries template info,
severity, and a `classification` block with CVE id(s) and a CVSS score, which
maps cleanly onto our Finding model.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Iterable

from netrecon.models import Finding
from netrecon.safety import assert_in_scope


class NucleiNotFound(RuntimeError):
    pass


def run_nuclei(
    targets: Iterable[str],
    subnets: Iterable[str],
    out_jsonl: str | Path,
    nuclei_bin: str = "nuclei",
    severity: Iterable[str] | None = None,
) -> Path:
    targets = list(targets)
    assert_in_scope(targets, subnets)
    if shutil.which(nuclei_bin) is None:
        raise NucleiNotFound(
            f"{nuclei_bin!r} not found on PATH. Install nuclei, or run the pipeline "
            "against saved JSONL (--nuclei-jsonl)."
        )
    out_jsonl = Path(out_jsonl)
    args = [nuclei_bin, "-jsonl", "-o", str(out_jsonl)]
    if severity:
        args += ["-severity", ",".join(severity)]
    for t in targets:
        args += ["-target", t]
    subprocess.run(args, check=True)
    return out_jsonl


def parse_nuclei_jsonl(source: str | Path) -> list[Finding]:
    """Parse Nuclei JSONL (file path or raw text) into findings."""
    text = _read(source)
    findings: list[Finding] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        findings.append(_finding_from_obj(obj))
    return findings


def _read(source: str | Path) -> str:
    if isinstance(source, Path) or (isinstance(source, str) and "\n" not in source and "{" not in source):
        return Path(source).read_text(encoding="utf-8")
    return source  # already raw JSONL text


def _finding_from_obj(obj: dict) -> Finding:
    info = obj.get("info", {}) or {}
    classification = info.get("classification") or {}

    host = _host_ip(obj)
    port = _port(obj)

    cve = classification.get("cve-id") or []
    if isinstance(cve, str):
        cve = [cve]
    cve = [c.upper() for c in cve]

    cvss = classification.get("cvss-score")
    try:
        cvss = float(cvss) if cvss not in (None, "") else None
    except (TypeError, ValueError):
        cvss = None

    references = info.get("reference") or []
    if isinstance(references, str):
        references = [references]

    return Finding(
        host=host,
        port=port,
        title=info.get("name") or obj.get("template-id", "nuclei finding"),
        source="nuclei",
        severity=(info.get("severity") or "unknown").lower(),
        cvss=cvss,
        cve=cve,
        description=info.get("description", "") or "",
        reference=list(references),
        matched_at=obj.get("matched-at") or obj.get("host", ""),
    )


def _host_ip(obj: dict) -> str:
    # Prefer the resolved IP; fall back to the host field (strip scheme/port).
    ip = obj.get("ip")
    if ip:
        return ip
    host = obj.get("host", "")
    host = host.split("://")[-1]
    return host.split(":")[0].split("/")[0]


def _port(obj: dict) -> int | None:
    port = obj.get("port")
    if port:
        try:
            return int(port)
        except (TypeError, ValueError):
            pass
    matched = obj.get("matched-at", "") or obj.get("host", "")
    matched = matched.split("://")[-1]
    if ":" in matched:
        tail = matched.split(":", 1)[1].split("/")[0]
        if tail.isdigit():
            return int(tail)
    return None
