# plan.md — netrecon-lab

Design + decision log. **Update this incrementally on every step** (see `CLAUDE.md`).

## Goal
Build an isolated, deliberately-vulnerable home lab and a Python recon/vuln scanner that
correlates Nmap + a CVE source into one CVSS-ranked report, then prove attack-surface reduction
via firewall segmentation (before/after).

## Architecture
```
            host-only / isolated network (no internet route)
   ┌────────────────┐   ┌──────────────────┐   ┌────────────────────┐
   │ scanner host   │   │ vulnerable target │   │ to-be-hardened srv │
   │ (Python + nmap │──▶│ Metasploitable2 / │   │ (segment behind    │
   │  + nuclei)     │   │ VulnHub VM        │   │  firewall)         │
   └────────────────┘   └──────────────────┘   └────────────────────┘
            │                    ▲
            └──── firewall (pfSense/OPNsense/nftables) between segments ─┘
```

### Scanner pipeline
1. **Discovery** — `nmap` host discovery across the lab subnet.
2. **Enumeration** — service/version detection (`-sV`) + targeted NSE scripts.
3. **Parse** — read Nmap XML into normalized host/port/service records.
4. **CVE matching** — run Nuclei and/or OpenVAS/Greenbone against discovered services.
5. **Correlate** — merge into one normalized findings JSON.
6. **Score & report** — map each finding to CVSS, sort by severity, emit ranked Markdown
   report with remediation recommendations.

## Tech decisions
- Language: **Python** (subprocess wrappers; XML/JSON parsing).
- CVE source: **Nuclei** first (lighter to run); OpenVAS/Greenbone as a stretch.
- Firewall: start with **nftables** (scriptable, no extra VM); pfSense/OPNsense optional.
- Reports: machine-readable JSON + human Markdown; lab IPs sanitised before publishing.

## Phases
- **P0 — Scaffold:** repo, docs, disclaimer, `.gitignore`, Python project skeleton.
- **P1 — Lab:** build 3-box host-only network; confirm isolation.
- **P2 — Manual nmap:** learn flags/NSE/output formats by hand; capture sample XML.
- **P3 — Scanner core:** Python nmap wrapper + XML parser → normalized JSON.
- **P4 — CVE + scoring:** integrate Nuclei, map CVSS, ranked Markdown report.
- **P5 — Segmentation:** firewall rules block discovered paths; re-scan; before/after diff.
- **P6 — Polish:** network diagrams, sample sanitised report, CV bullet, final README pass.

## Open questions / risks
- Greenbone/OpenVAS setup is heavy — keep it optional behind Nuclei.
- Need a clean way to sanitise lab IPs in published reports.
- Confirm host-only network truly has no internet route before any scan.

## Decision log
- 2026-06-25 — Project scaffolded; chose nftables + Nuclei as the default path.
