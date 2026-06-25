# checklist.md — netrecon-lab

Progress tracker. **Tick items and add follow-ups on every step**, in the same commit as the work
(see `CLAUDE.md`). Each ticked step should correspond to a commit + push.

## P0 — Scaffold
- [x] Read `README.md`, capture scope
- [x] Create `CLAUDE.md`, `plan.md`, `checklist.md`
- [x] `.gitignore` (secrets, scan outputs, VM images, Python artifacts)
- [x] Init local git repo + link GitHub remote
- [x] First push to `origin main`
- [x] Responsible-use / scope disclaimer file (`DISCLAIMER.md`)
- [x] Python project skeleton (`pyproject.toml`, `netrecon/` package, CLI)

## P1 — Lab build (owner's hands-on step; tooling + docs done)
- [x] Documented 3-box host-only topology (`docs/lab-setup.md`)
- [x] Documented isolation check (no public-internet route)
- [x] Network diagram before/after (`docs/network-diagram.md`)
- [ ] Stand up the actual VMs (Metasploitable2 + hardened server) — manual

## P2 — Manual nmap
- [x] Documented host-discovery + `-sV`/`--script vuln` flows (`docs/lab-setup.md`)
- [x] Captured sample Nmap XML for the parser (`tests/fixtures/`)

## P3 — Scanner core
- [x] Scope guard enforced in code (`netrecon/safety.py`)
- [x] Python nmap wrapper (subprocess, scope-checked)
- [x] Parse Nmap XML (+ NSE vuln / vulners) → normalized model
- [x] Emit normalized findings JSON

## P4 — CVE matching + scoring
- [x] Integrate Nuclei (runner + JSONL parser)
- [x] Map findings to CVSS, sort by severity
- [x] Correlate/dedup Nmap + Nuclei into one report
- [x] Ranked Markdown report
- [ ] (Stretch) Integrate OpenVAS/Greenbone

## P5 — Segmentation exercise
- [x] nftables generator (deny-by-default) from findings (`netrecon harden`)
- [x] Attack-surface scoring + before/after diff (`netrecon diff`)
- [x] Demo before/after on fixtures — **97.1% reduction**
- [ ] Re-run on the real VMs once the lab is up — manual

## P6 — Polish / definition of done
- [x] Sample sanitised vuln-assessment report in repo (`examples/`)
- [x] Network diagram (after segmentation)
- [x] Responsible-use disclaimer surfaced in README + reports
- [x] Test suite (`pytest`, 28 tests green)
- [x] CV bullet validated against delivered work
