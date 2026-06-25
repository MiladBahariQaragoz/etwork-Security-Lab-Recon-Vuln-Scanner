# netrecon-lab — project guide for Claude

A deliberately-vulnerable **home network security lab** plus a Python **recon / vulnerability
scan orchestrator**. The scanner wraps `nmap` (host discovery, service/version, NSE), parses its
XML, runs a CVE source (Nuclei and/or OpenVAS/Greenbone), and correlates everything into one
normalized JSON + a ranked Markdown vuln report. A segmentation exercise (firewall rules +
re-scan) then demonstrates measurable attack-surface reduction.

Full scope lives in `README.md`; the design lives in `plan.md`; progress is tracked in
`checklist.md`.

## Repository
- Remote: https://github.com/MiladBahariQaragoz/etwork-Security-Lab-Recon-Vuln-Scanner
- This folder is its **own** git repo (the parent `JOB` repo git-ignores `Sec-CV/`).
- Default branch: `main`.

## Git workflow — IMPORTANT (commit + push every step)
**Every discrete step gets its own commit + push.** As soon as a unit of work is finished:
1. `git add` the relevant files,
2. `git commit` with a clear, conventional message describing that one step,
3. `git push` to `origin main`.

Keep commits small and single-purpose so history is easy to debug. Do **not** batch unrelated
changes into one commit. **Never commit secrets** or anything that isn't your own lab —
`.env`, keys, raw scan outputs, and VM images are git-ignored.
End commit messages with the standard `Co-Authored-By: Claude ...` trailer.

## Living docs — IMPORTANT (update incrementally every step)
`README.md`, `plan.md`, and `checklist.md` are **living documents**. On every step:
- tick the matching item in `checklist.md` (and add follow-ups discovered along the way),
- update `plan.md` if the design/decisions changed,
- keep `README.md` accurate as features land.
These doc updates go in the **same commit** as the step they describe — never let the docs drift
behind the code.

## Stack & conventions
- **Python** for the scanner/orchestrator; shells out to `nmap`, `nuclei`, OpenVAS/Greenbone.
- Output: normalized findings JSON + a ranked Markdown report; findings scored by **CVSS**.
- Lab is **host-only / isolated** — confirm no route to the public internet before any scan.

## Responsible use — NON-NEGOTIABLE
Only ever scan hosts **you own** inside the isolated lab. Every report and the README must carry a
scope / responsible-use disclaimer. No scanning of third-party or internet hosts, ever.
