# Example artifacts (sanitised, lab-only)

These are produced by running `netrecon` against the saved fixture output in
`../tests/fixtures/` (a Metasploitable2-style host on `192.168.56.0/24`). They are committed
so the report format and the before/after segmentation result are visible without a lab.

Reproduce:
```bash
netrecon scan --nmap-xml ../tests/fixtures/metasploitable_before.xml \
              --nuclei-jsonl ../tests/fixtures/nuclei_before.jsonl \
              -o . --name sample-before
netrecon scan --nmap-xml ../tests/fixtures/metasploitable_after.xml --no-nuclei \
              -o . --name sample-after
netrecon harden sample-before.json -o lab-segment.nft
netrecon diff sample-before.json sample-after.json
```

| File | What it is |
|---|---|
| `sample-before.md` / `.json` | Vuln-assessment report before hardening (6 ports, 5 findings) |
| `sample-after.md` / `.json` | Report after applying the firewall ruleset (1 port, 0 findings) |
| `lab-segment.nft` | Generated deny-by-default nftables ruleset |

## Result
```
Attack-surface comparison (before -> after):
  Open ports:     6 -> 1
  Findings:       5 -> 0
  Surface score:  35.0 -> 1.0
  Reduction:      97.1%
```
