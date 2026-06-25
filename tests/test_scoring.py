from netrecon.models import Finding, Host, Port, Report, Service
from netrecon.scoring import (
    attack_surface_score,
    normalize_severity,
    rank_findings,
    severity_from_cvss,
    surface_diff,
)


def test_cvss_bands():
    assert severity_from_cvss(9.8) == "critical"
    assert severity_from_cvss(7.5) == "high"
    assert severity_from_cvss(5.0) == "medium"
    assert severity_from_cvss(2.0) == "low"
    assert severity_from_cvss(0.0) == "info"
    assert severity_from_cvss(None) == "unknown"


def test_normalize_prefers_cvss_over_label():
    f = Finding(host="h", title="t", source="x", severity="low", cvss=9.9)
    assert normalize_severity(f) == "critical"


def test_rank_orders_critical_first():
    fs = [
        Finding(host="h", title="low", source="x", severity="low"),
        Finding(host="h", title="crit", source="x", cvss=10.0),
        Finding(host="h", title="med", source="x", cvss=5.0),
    ]
    ranked = rank_findings(fs)
    assert [f.title for f in ranked] == ["crit", "med", "low"]


def _report(open_ports, findings):
    host = Host(
        ip="192.168.56.101",
        ports=[Port(port=p, state="open", service=Service(name="x")) for p in open_ports],
    )
    return Report(target_subnet="lab", generated_at="t", hosts=[host], findings=findings)


def test_attack_surface_counts_open_ports_and_findings():
    r = _report([21, 22], [Finding(host="192.168.56.101", port=21, title="c", source="x", cvss=10.0)])
    # 2 open ports (2.0) + 1 critical finding on an open port (10.0) = 12.0
    assert attack_surface_score(r) == 12.0


def test_finding_on_closed_port_does_not_count():
    r = _report([22], [Finding(host="192.168.56.101", port=21, title="c", source="x", cvss=10.0)])
    # port 21 not open -> finding excluded; only 1 open port
    assert attack_surface_score(r) == 1.0


def test_surface_diff_reduction():
    before = _report([21, 22, 80], [Finding(host="192.168.56.101", port=21, title="c", source="x", cvss=10.0)])
    after = _report([22], [])
    d = surface_diff(before, after)
    assert d["before_open_ports"] == 3
    assert d["after_open_ports"] == 1
    assert d["reduction_pct"] > 0
