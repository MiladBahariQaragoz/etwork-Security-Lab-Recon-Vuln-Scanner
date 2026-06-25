"""netrecon — recon / vulnerability-scan orchestrator for an isolated home lab.

Wraps Nmap and Nuclei, correlates their output into one normalized findings set,
ranks it by CVSS, and emits JSON + Markdown reports. A scope guard refuses to
target anything outside the configured lab subnets.

RESPONSIBLE USE: only scan hosts you own inside your isolated lab. See DISCLAIMER.md.
"""

__version__ = "0.1.0"
