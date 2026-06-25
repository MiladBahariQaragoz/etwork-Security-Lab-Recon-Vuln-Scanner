from conftest import FIXTURES

from netrecon.correlate import correlate
from netrecon.nmap import parse_nmap_xml
from netrecon.nuclei import parse_nuclei_jsonl


def _build():
    hosts, nmap_findings = parse_nmap_xml(FIXTURES / "metasploitable_before.xml")
    nuclei_findings = parse_nuclei_jsonl(FIXTURES / "nuclei_before.jsonl")
    return correlate(hosts, nmap_findings + nuclei_findings, target_subnet="192.168.56.0/24")


def test_dedup_merges_shared_cve():
    report = _build()
    # CVE-2011-2523 is seen by both nmap (vulners) and nuclei -> one finding.
    matches = [f for f in report.findings if "CVE-2011-2523" in f.cve]
    assert len(matches) == 1
    assert "+" in matches[0].source  # merged source label


def test_merged_finding_keeps_cvss_and_description():
    report = _build()
    f = next(f for f in report.findings if "CVE-2011-2523" in f.cve)
    assert f.cvss == 10.0
    assert f.severity == "critical"
    assert "backdoor" in f.description.lower()


def test_summary_populated():
    report = _build()
    s = report.summary
    assert s["hosts_up"] == 1
    assert s["open_ports"] == 6
    assert s["total_findings"] > 0
    assert s["severity"]["critical"] >= 1
    assert s["attack_surface_score"] > 0


def test_findings_ranked_critical_first():
    report = _build()
    severities = [f.severity for f in report.findings]
    # first finding should be the highest severity present
    assert severities[0] == "critical"
