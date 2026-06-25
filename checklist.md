# checklist.md — netrecon-lab

Progress tracker. **Tick items and add follow-ups on every step**, in the same commit as the work
(see `CLAUDE.md`). Each ticked step should correspond to a commit + push.

## P0 — Scaffold
- [x] Read `README.md`, capture scope
- [x] Create `CLAUDE.md`, `plan.md`, `checklist.md`
- [x] `.gitignore` (secrets, scan outputs, VM images, Python artifacts)
- [x] Init local git repo + link GitHub remote
- [x] First push to `origin main`
- [ ] Responsible-use / scope disclaimer file
- [ ] Python project skeleton (`pyproject.toml` or `requirements.txt`, package layout)

## P1 — Lab build
- [ ] 3-box host-only network (scanner / vulnerable target / to-be-hardened server)
- [ ] Confirm network isolation (no public-internet route)
- [ ] Document lab in `plan.md` + network diagram (before)

## P2 — Manual nmap
- [ ] Host-discovery sweep; learn flags
- [ ] Service/version (`-sV`) + NSE scripts
- [ ] Save sample Nmap XML output for the parser

## P3 — Scanner core
- [ ] Python nmap wrapper (subprocess)
- [ ] Parse Nmap XML → normalized host/port/service records
- [ ] Emit normalized findings JSON

## P4 — CVE matching + scoring
- [ ] Integrate Nuclei
- [ ] (Stretch) Integrate OpenVAS/Greenbone
- [ ] Map findings to CVSS, sort by severity
- [ ] Ranked Markdown report with remediation

## P5 — Segmentation exercise
- [ ] Firewall rules (nftables) blocking discovered attack paths
- [ ] Re-scan and capture results
- [ ] Before/after attack-surface diff (quantified)

## P6 — Polish / definition of done
- [ ] Network diagram (after segmentation)
- [ ] Sample sanitised vuln-assessment report in repo
- [ ] Responsible-use disclaimer surfaced in README + reports
- [ ] CV bullet validated against delivered work
