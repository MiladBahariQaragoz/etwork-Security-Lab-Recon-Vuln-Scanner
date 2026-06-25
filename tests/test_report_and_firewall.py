from conftest import FIXTURES

from netrecon.correlate import correlate
from netrecon.firewall import blocked_ports, generate_nftables
from netrecon.nmap import parse_nmap_xml
from netrecon.nuclei import parse_nuclei_jsonl
from netrecon.report import load_json, save_json, to_markdown


def _before_report():
    hosts, nf = parse_nmap_xml(FIXTURES / "metasploitable_before.xml")
    nu = parse_nuclei_jsonl(FIXTURES / "nuclei_before.jsonl")
    return correlate(hosts, nf + nu, target_subnet="192.168.56.0/24")


def test_markdown_has_disclaimer_and_findings():
    md = to_markdown(_before_report())
    assert "DISCLAIMER.md" in md
    assert "Vulnerability Assessment Report" in md
    assert "CVE-2011-2523" in md


def test_json_roundtrip(tmp_path):
    report = _before_report()
    p = save_json(report, tmp_path / "r.json")
    loaded = load_json(p)
    assert loaded.target_subnet == report.target_subnet
    assert len(loaded.findings) == len(report.findings)
    assert len(loaded.hosts[0].open_ports()) == 6


def test_firewall_blocks_discovered_except_allowed():
    report = _before_report()
    blocked = blocked_ports(report, allowed_services=[22])
    assert 22 not in blocked
    assert {21, 23, 80, 445, 3306} <= set(blocked)


def test_nftables_ruleset_is_deny_by_default():
    report = _before_report()
    nft = generate_nftables(report, allowed_services=[22])
    assert "policy drop" in nft
    assert "tcp dport { 22 } accept" in nft
    assert "flush ruleset" in nft
