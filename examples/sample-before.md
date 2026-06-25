# Vulnerability Assessment Report

> ⚠️ **Scope:** generated against an isolated, owner-operated lab only. Lab IPs may be sanitised. See `DISCLAIMER.md`.

- **Target subnet:** `192.168.56.0/24`
- **Generated:** 2026-06-25T10:31:41+00:00
- **Hosts up:** 1
- **Open ports:** 6
- **Findings:** 5
- **Attack-surface score:** 35.0

## Severity summary

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 3 |
| Low | 1 |

## Hosts & exposed services

### 192.168.56.101 (metasploitable.lab) — up

| Port | Proto | Service | Version |
|---|---|---|---|
| 21 | tcp | ftp | vsftpd 2.3.4 |
| 22 | tcp | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 |
| 23 | tcp | telnet | Linux telnetd |
| 80 | tcp | http | Apache httpd 2.2.8 |
| 445 | tcp | netbios-ssn | Samba smbd 3.0.20-Debian |
| 3306 | tcp | mysql | MySQL 5.0.51a-3ubuntu5 |

## Findings (ranked by severity / CVSS)

### 1. [CRITICAL] CVE-2011-2523 — `192.168.56.101:21`

- **CVSS:** 10.0 · **CVE:** CVE-2011-2523 · **Source:** nmap-nse+nuclei
- **Detail:** vsftpd 2.3.4 ships a backdoor that grants a root shell on port 6200 when a username ending in ':)' is supplied.
- **References:** <https://nvd.nist.gov/vuln/detail/CVE-2011-2523> <https://vulners.com/cve/CVE-2011-2523>

### 2. [HIGH] CVE-2017-7679 — `192.168.56.101:80`

- **CVSS:** 7.5 · **CVE:** CVE-2017-7679 · **Source:** nmap-nse+nuclei
- **Detail:** End-of-life Apache 2.2.8 with multiple known CVEs.
- **References:** <https://httpd.apache.org/> <https://vulners.com/cve/CVE-2017-7679>

### 3. [HIGH] smb-vuln-cve-2017-7494 — `192.168.56.101`

- **CVSS:** — · **CVE:** CVE-2017-7494 · **Source:** nmap-nse
- **Detail:** VULNERABLE: Samba SambaCry RCE (CVE-2017-7494). State: VULNERABLE. CVSS: 9.8

### 4. [HIGH] Telnet service exposes cleartext credentials — `192.168.56.101:23`

- **CVSS:** — · **CVE:** — · **Source:** nuclei
- **Detail:** Telnet transmits credentials in cleartext; sniffable on the segment.
- **References:** <https://owasp.org/>

### 5. [LOW] MySQL 5.0 reachable on the network — `192.168.56.101:3306`

- **CVSS:** — · **CVE:** — · **Source:** nuclei
- **Detail:** Database service is reachable from the scanner segment.

