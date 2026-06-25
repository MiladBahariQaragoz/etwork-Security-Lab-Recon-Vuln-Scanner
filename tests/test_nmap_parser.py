from conftest import FIXTURES

from netrecon.nmap import parse_nmap_xml


def test_parses_hosts_and_open_ports():
    hosts, findings = parse_nmap_xml(FIXTURES / "metasploitable_before.xml")
    assert len(hosts) == 1
    h = hosts[0]
    assert h.ip == "192.168.56.101"
    assert h.hostname == "metasploitable.lab"
    open_ports = {p.port for p in h.open_ports()}
    assert {21, 22, 23, 80, 445, 3306} <= open_ports


def test_service_version_extracted():
    hosts, _ = parse_nmap_xml(FIXTURES / "metasploitable_before.xml")
    ftp = next(p for p in hosts[0].ports if p.port == 21)
    assert ftp.service.product == "vsftpd"
    assert ftp.service.version == "2.3.4"
    assert "cpe:/a:vsftpd:vsftpd:2.3.4" in ftp.service.cpe


def test_vulners_findings_with_cvss():
    _, findings = parse_nmap_xml(FIXTURES / "metasploitable_before.xml")
    by_cve = {tuple(f.cve): f for f in findings if f.cve}
    assert ("CVE-2011-2523",) in by_cve
    assert by_cve[("CVE-2011-2523",)].cvss == 10.0
    assert ("CVE-2017-7679",) in by_cve
    assert by_cve[("CVE-2017-7679",)].cvss == 7.5


def test_host_level_vuln_script_finding():
    _, findings = parse_nmap_xml(FIXTURES / "metasploitable_before.xml")
    samba = [f for f in findings if "CVE-2017-7494" in f.cve]
    assert samba, "expected the host-level smb-vuln finding"
    assert samba[0].port is None  # host script -> no port


def test_after_scan_has_only_ssh_open():
    hosts, _ = parse_nmap_xml(FIXTURES / "metasploitable_after.xml")
    open_ports = {p.port for p in hosts[0].open_ports()}
    assert open_ports == {22}


def test_parse_from_raw_string():
    xml = (FIXTURES / "metasploitable_before.xml").read_text(encoding="utf-8")
    hosts, _ = parse_nmap_xml(xml)
    assert hosts[0].ip == "192.168.56.101"
