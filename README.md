# 02 — Home Network Security Lab + Recon/Vuln Scanner

**Difficulty:** ⭐ · **Est. effort:** 2–3 weeks · **Repo name idea:** `netrecon-lab`

## Why this project
**Network security is the #2 most-demanded gap (38% of jobs)** and vulnerability assessment
shows up in 8%. You can't claim either without having scanned, mapped, and reasoned about a
network. This builds a deliberately-vulnerable lab and a scanner that finds the holes.

## Skills this proves (put on CV)
- **Network security** & network reconnaissance
- **Vulnerability assessment** & scanning (Nmap, OpenVAS/Greenbone, Nuclei)
- Firewall configuration & network segmentation
- Service hardening & attack-surface reduction

## Scope / what you build
A small **lab network** + a Python **recon/vuln-scan orchestrator** that produces a vuln report.

1. **Lab:** an isolated host-only network with 3 boxes — your scanner host, a
   **deliberately vulnerable** target (Metasploitable2 / VulnHub VM), and a "to-be-hardened"
   server. Add a software firewall (pfSense/OPNsense VM or nftables) between segments.
2. **Scanner (Python wrapper):** orchestrates `nmap` (host discovery, service/version, NSE
   scripts), parses XML output, then runs **Nuclei** and/or **OpenVAS/Greenbone** for CVE
   matching. Correlates findings into a single normalized JSON + Markdown report.
3. **Risk scoring:** map each finding to CVSS, sort by severity, recommend remediation.
4. **Segmentation exercise:** write firewall rules that block the discovered attack paths,
   re-scan, and show the reduced attack surface (before/after).
5. **Bonus:** capture traffic with Wireshark/`tcpdump`, document a cleartext-credential or
   weak-protocol finding (e.g. Telnet, SMBv1).

## Definition of done
- [x] Public repo with a sample vuln-assessment report (sanitised lab IPs) — [`examples/`](examples/).
- [x] Network diagram of the lab (before/after segmentation) — [`docs/network-diagram.md`](docs/network-diagram.md).
- [x] Scanner correlates Nmap + a CVE source into one ranked report — `netrecon scan`.
- [x] Documented before/after attack-surface reduction from firewall rules — **97.1%** in the demo run.
- [x] A "responsible use / scope" disclaimer — only scan your own lab — [`DISCLAIMER.md`](DISCLAIMER.md).

## Quickstart (the `netrecon` tool)
Pure-stdlib Python 3.11+; the real scanners (`nmap`, `nuclei`) are optional — the pipeline also
runs against saved tool output, which is how the committed examples are produced.

```bash
# 1. Point the scope guard at YOUR host-only lab subnet
$EDITOR netrecon.toml          # lab.subnets = ["192.168.56.0/24"]

# 2. Live scan (needs nmap/nuclei on PATH); refuses anything outside lab.subnets
python -m netrecon scan 192.168.56.101 -o output

# 2b. ...or run offline against saved scanner output
python -m netrecon scan --nmap-xml tests/fixtures/metasploitable_before.xml \
                        --nuclei-jsonl tests/fixtures/nuclei_before.jsonl -o output

# 3. Generate a deny-by-default nftables ruleset from the findings
python -m netrecon harden output/report.json -o output/lab-segment.nft

# 4. Re-scan behind the firewall, then quantify the reduction
python -m netrecon diff before.json after.json
```

Commands: `scan` (recon + vuln → ranked JSON + Markdown), `report` (re-render MD from JSON),
`harden` (findings → nftables), `diff` (before/after attack-surface). Run `pytest` for the suite.

- **Design & decisions:** [`plan.md`](plan.md) · **Progress:** [`checklist.md`](checklist.md)
- **Lab build & isolation:** [`docs/lab-setup.md`](docs/lab-setup.md)
- **Safety boundary:** scope enforced in code ([`netrecon/safety.py`](netrecon/safety.py)) + [`DISCLAIMER.md`](DISCLAIMER.md)

## Build order
1. Build the host-only lab; confirm isolation (no scanning the public internet).
2. Manual `nmap` sweeps — learn flags, NSE, output formats.
3. Wrap it in Python; add Nuclei/OpenVAS; build the report.
4. Add segmentation + re-scan to prove impact.

## Learning resources
- Nmap official book (free online), TryHackMe "Network Security" / "Nmap" rooms.
- Greenbone/OpenVAS docs, ProjectDiscovery Nuclei docs.
- pfSense/OPNsense getting-started guides.

## CV bullet (target)
> Designed a segmented home-lab network and built a Python recon/vulnerability scanner
> (Nmap + Nuclei + Greenbone) that ranks findings by CVSS; demonstrated ~60% attack-surface
> reduction through firewall segmentation.
