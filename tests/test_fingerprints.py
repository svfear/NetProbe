import pytest

from scanner.models import PortResult, PortStatus, ScanProtocol, ScanTechnique
from scanner.services.fingerprints import FingerprintDB, MatchRule
from scanner.scanners.tcp import TCPConnectScanner
from scanner.scanners.udp import UDPScanner


@pytest.fixture(scope="module")
def db():
    return FingerprintDB()


def test_fingerprint_database_loads(db):
    assert len(db.probes) == 7
    assert len(db.port_hints) == 27
    assert db.get_null_probe() is not None


def test_ssh_banner_matches_with_version(db):
    banner = "SSH-2.0-OpenSSH_9.6\r\n"
    match = db.match_response(banner, db.get_null_probe().matches)
    assert match is not None
    assert match.service == "ssh"
    assert match.product == "OpenSSH"
    assert match.version == "9.6"
    assert match.confidence == 95


def test_ftp_banner_matches(db):
    match = db.match_response("220 (vsFTPd 3.0.5)\r\n", db.get_null_probe().matches)
    assert match is not None
    assert match.service == "ftp"
    assert match.version == "3.0.5"


def test_unknown_banner_does_not_match(db):
    assert db.match_response("hello there\r\n", db.get_null_probe().matches) is None


def test_higher_confidence_rule_wins(db):
    rules = [
        MatchRule(service="generic", pattern="Server:", confidence=50),
        MatchRule(service="nginx", pattern="nginx/([\\d.]+)", product="nginx", version="$1", confidence=95),
    ]
    for r in rules:
        r.compile()
    match = db.match_response("HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n", rules)
    assert match.service == "nginx"
    assert match.version == "1.25.3"


def test_invalid_regex_is_skipped_not_raised(caplog):
    rule = MatchRule(service="bad", pattern="([unclosed", confidence=90)
    rule.compile()
    assert rule._compiled is None
    assert FingerprintDB.match_response("anything", [rule]) is None


def test_protocol_probes_are_gated_by_port(db):
    http_probe = [p for p in db.get_probes_for_port(80) if p.name == "HTTPGet"]
    assert http_probe, "HTTP probe should be offered on port 80"
    assert not [p for p in db.get_probes_for_port(18080) if p.name == "HTTPGet"]


def test_port_hint_fallback(db):
    hint = db.get_port_hint(3306)
    assert hint is not None and hint.service == "mysql"
    assert db.get_port_hint(12345) is None


def test_probe_payload_substitutes_host():
    rule = MatchRule(service="http", pattern=".*", confidence=10)
    rule.compile()
    from scanner.services.fingerprints import Probe
    probe = Probe(name="HTTPGet", protocol="tcp", payload="GET / HTTP/1.1\\r\\nHost: {host}\\r\\n\\r\\n",
                  ports=[80], matches=[rule])
    assert b"Host: example.com" in probe.get_payload_bytes(host="example.com")


def test_connect_scanner_reports_its_effective_technique():
    assert TCPConnectScanner().effective_technique == ScanTechnique.TCP_CONNECT
    assert UDPScanner().effective_technique == ScanTechnique.UDP


def test_applying_a_match_flattens_hostile_text():
    """A banner reaches product/version through a regex capture group, so the
    values must be made safe where they enter the model."""
    from scanner.services.detector import ServiceDetector
    from scanner.services.fingerprints import MatchResult
    port_result = PortResult(port=22, protocol=ScanProtocol.TCP, status=PortStatus.OPEN)
    ServiceDetector._apply_match(port_result, MatchResult(service='ssh', product='a\x1b]0;x\x07b', version='v' * 500))
    assert '\x1b' not in port_result.product
    assert '\x07' not in port_result.product
    assert len(port_result.version) <= 200
