# Lab setup — isolated host-only network

This describes the deliberately-vulnerable lab the scanner targets. **Everything here is
host-only with no route to the public internet** (see `../DISCLAIMER.md`).

## Topology (3 boxes, one host-only segment)

| Role | Example image | Lab IP | Notes |
|---|---|---|---|
| Scanner host | Kali / Ubuntu + `nmap`, `nuclei` | `192.168.56.10` | runs `netrecon` |
| Vulnerable target | **Metasploitable2** (or a VulnHub VM) | `192.168.56.101` | intentionally insecure — never expose |
| To-be-hardened server | minimal Ubuntu Server | `192.168.56.102` | gets the generated nftables ruleset |

A software firewall (nftables on the hardened box, or a pfSense/OPNsense VM acting as the
segment gateway) sits between the scanner segment and the target segment.

## Build (VirtualBox host-only example)
1. **Create a host-only network** `vboxnet0` = `192.168.56.0/24`, **DHCP disabled**, and (critically)
   leave it **not attached to NAT/bridged** so the VMs cannot reach the internet.
2. Attach all three VMs to that host-only adapter only.
3. **Import Metasploitable2** (`Metasploitable.vmdk`); log in `msfadmin/msfadmin`; note its IP.
4. Bring up the Ubuntu server and the scanner host on the same adapter.
5. Set `lab.subnets = ["192.168.56.0/24"]` in `../netrecon.toml`.

## Confirm isolation BEFORE scanning
On every VM:
```bash
ping -c1 8.8.8.8        # must FAIL (no internet route)
ip route                # default route should NOT leave the host-only net
```
If any box can reach the internet, fix the adapter config before continuing. The scanner's
scope guard also refuses any target outside `lab.subnets`, but network isolation is the
primary control.

## Manual nmap warm-up (learn the flags first)
```bash
nmap -sn 192.168.56.0/24                       # host discovery
nmap -sV -sC 192.168.56.101                    # service/version + default scripts
nmap -sV --script vuln -oX before.xml 192.168.56.101   # vuln NSE -> XML for the parser
```
Feed the resulting XML to `netrecon scan --nmap-xml before.xml` (see top-level `README.md`).

## Segmentation exercise
1. Scan the target → `before.json`.
2. `netrecon harden before.json -o lab-segment.nft` → deny-by-default ruleset.
3. Apply it on the hardened/gateway box: `sudo nft -f lab-segment.nft`.
4. Re-scan → `after.json`.
5. `netrecon diff before.json after.json` → quantified attack-surface reduction.
