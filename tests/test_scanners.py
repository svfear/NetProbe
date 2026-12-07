import asyncio

import pytest

from scanner.models import PortStatus
from scanner.scanners import tcp as tcp_module
from scanner.scanners.tcp import TCPConnectScanner, TCPSYNScanner


class FakeWriter:
    def __init__(self, sockname=("10.0.0.5", 40000), peername=("10.0.0.1", 22)):
        self._sockname = sockname
        self._peername = peername
        self.closed = False

    def get_extra_info(self, name, default=None):
        return {"sockname": self._sockname, "peername": self._peername}.get(name, default)

    def close(self):
        self.closed = True

    async def wait_closed(self):
        return None


def patch_open_connection(monkeypatch, behaviour):
    """behaviour() returns (reader, writer) or raises."""
    calls = {"n": 0}

    def fake_open_connection(host, port, **kwargs):
        calls["n"] += 1
        return behaviour(calls["n"])

    async def wrapper(host, port, **kwargs):
        return await fake_open_connection(host, port, **kwargs)

    monkeypatch.setattr(asyncio, "open_connection", wrapper)
    return calls


async def test_open_port(monkeypatch):
    async def behaviour(_n):
        return object(), FakeWriter()

    patch_open_connection(monkeypatch, behaviour)
    result = await TCPConnectScanner().scan_port("10.0.0.1", 22, timeout=1.0)
    assert result.status == PortStatus.OPEN
    assert result.reason == "connection established"
    assert result.rtt is not None


async def test_refused_port(monkeypatch):
    async def behaviour(_n):
        raise ConnectionRefusedError()

    patch_open_connection(monkeypatch, behaviour)
    result = await TCPConnectScanner().scan_port("10.0.0.1", 22, timeout=1.0)
    assert result.status == PortStatus.CLOSED
    assert result.reason == "connection refused"


async def test_timeout_is_retried_then_filtered(monkeypatch):
    async def behaviour(_n):
        raise asyncio.TimeoutError()

    calls = patch_open_connection(monkeypatch, behaviour)
    result = await TCPConnectScanner(retries=2).scan_port("10.0.0.1", 22, timeout=0.01)
    assert result.status == PortStatus.FILTERED
    assert calls["n"] == 3, "one attempt plus two retries"


async def test_refused_is_not_retried(monkeypatch):
    async def behaviour(_n):
        raise ConnectionRefusedError()

    calls = patch_open_connection(monkeypatch, behaviour)
    await TCPConnectScanner(retries=3).scan_port("10.0.0.1", 22, timeout=1.0)
    assert calls["n"] == 1


async def test_loopback_self_connection_is_not_reported_open(monkeypatch):
    """Regression: a simultaneous open with our own socket looked like an open port."""

    async def behaviour(_n):
        return object(), FakeWriter(sockname=("127.0.0.1", 45123), peername=("127.0.0.1", 45123))

    patch_open_connection(monkeypatch, behaviour)
    result = await TCPConnectScanner().scan_port("127.0.0.1", 45123, timeout=1.0)
    assert result.status == PortStatus.CLOSED
    assert "self-connection" in result.reason


def test_syn_scanner_reports_connect_when_unprivileged(monkeypatch):
    monkeypatch.setattr(tcp_module, "check_raw_socket_privilege", lambda: False)
    scanner = TCPSYNScanner()
    assert scanner.effective_technique.value == "TCP Connect"


def test_syn_scanner_reports_syn_when_privileged(monkeypatch):
    monkeypatch.setattr(tcp_module, "check_raw_socket_privilege", lambda: True)
    monkeypatch.setattr(tcp_module, "SCAPY_AVAILABLE", True)
    scanner = TCPSYNScanner()
    assert scanner.effective_technique.value == "TCP SYN"


# --- SYN scan response handling -------------------------------------------

from scapy.all import ICMP, IP, TCP
from scanner.scanners.tcp import classify_syn_response


def _tcp_packet(port, sport, flags='SA', ack=12345):
    return IP(src='10.0.0.1', dst='10.0.0.5') / TCP(sport=port, dport=sport, flags=flags, ack=ack)


def test_syn_ack_from_the_probed_port_is_open():
    status, reason = classify_syn_response(_tcp_packet(22, 40000), 22, 40000)
    assert status == PortStatus.OPEN
    assert 'syn-ack' in reason


def test_a_reply_from_another_conversation_is_ignored():
    """Regression: any SYN-ACK that arrived during the wait used to count as an
    open port, including one belonging to a different conversation."""
    assert classify_syn_response(IP(src='10.0.0.9') / TCP(sport=443, dport=40000, flags='SA'), 22, 40000) is None
    assert classify_syn_response(IP(src='10.0.0.1') / TCP(sport=22, dport=40001, flags='SA'), 22, 40000) is None


def test_rst_is_closed():
    status, _ = classify_syn_response(_tcp_packet(22, 40000, flags='RA'), 22, 40000)
    assert status == PortStatus.CLOSED


def test_icmp_unreachable_is_filtered():
    status, reason = classify_syn_response(IP() / ICMP(type=3, code=3), 22, 40000)
    assert status == PortStatus.FILTERED
    assert 'unreachable' in reason


def test_no_response_is_not_an_answer():
    assert classify_syn_response(None, 22, 40000) is None


async def test_syn_scan_ignores_unrelated_traffic(monkeypatch):
    scanner = TCPSYNScanner.__new__(TCPSYNScanner)
    scanner.retries = 0
    scanner.has_scapy = True
    scanner.has_privilege = True
    monkeypatch.setattr(scanner, '_scapy_syn_probe', lambda host, port, timeout, sport: IP() / TCP(sport=443, dport=sport, flags='SA'))
    result = await scanner.scan_port('10.0.0.1', 22, 0.01)
    assert result.status == PortStatus.FILTERED


def test_rst_teardown_carries_the_acknowledgement(monkeypatch):
    """Regression: the RST went out with seq 0, which targets often ignore."""
    sent = {}
    monkeypatch.setattr(tcp_module, 'send', lambda packet, **kwargs: sent.update(seq=int(packet[TCP].seq), flags=str(packet[TCP].flags)))
    scanner = TCPSYNScanner.__new__(TCPSYNScanner)
    scanner._scapy_send_rst('10.0.0.1', 22, 40000, 12345)
    assert sent['seq'] == 12345
    assert 'R' in sent['flags']


def test_the_syn_probe_carries_a_capture_filter():
    """Without a filter every packet on the interface reaches userspace."""
    assert tcp_module.syn_capture_filter(22) == "tcp port 22 or icmp"


def test_the_syn_probe_drops_the_filter_when_bpf_is_unavailable(monkeypatch):
    """A missing libpcap must cost the filter, not the scan."""
    calls = []

    def fake_sr1(packet, **kwargs):
        calls.append(kwargs)
        if "filter" in kwargs:
            raise OSError("cannot compile filter")
        return "reply"

    monkeypatch.setattr(tcp_module, "sr1", fake_sr1)
    scanner = TCPSYNScanner()
    scanner.has_scapy = True
    scanner.has_privilege = True
    assert scanner._scapy_syn_probe("10.0.0.1", 22, 1.0, 40000) == "reply"
    assert scanner._scapy_syn_probe("10.0.0.1", 443, 1.0, 40001) == "reply"
    assert calls[0]["filter"] == "tcp port 22 or icmp"
    assert "filter" not in calls[1], "the filter was retried after failing once"
    assert scanner.use_capture_filter is False


async def test_a_syn_scan_reports_an_open_port_from_a_real_reply(monkeypatch):
    """Regression: the probe used a RandShort field as its source port.

    A RandShort re-randomises on every read, so the reply was compared against
    a different number than the one that went on the wire and every answer was
    discarded. A SYN scan therefore reported every port as filtered, open ones
    included, and the mocked tests could not see it because the fake reply
    echoed the field object back.
    """
    def fake_probe(host, port, timeout, sport):
        sent = IP(dst=host) / TCP(sport=sport, dport=port, flags='S')
        wire_sport = int(IP(bytes(sent))[TCP].sport)
        return IP(src=host) / TCP(sport=port, dport=wire_sport, flags='SA', ack=1)

    scanner = TCPSYNScanner.__new__(TCPSYNScanner)
    scanner.retries = 0
    scanner.has_scapy = True
    scanner.has_privilege = True
    monkeypatch.setattr(scanner, '_scapy_syn_probe', fake_probe)
    monkeypatch.setattr(tcp_module, 'send', lambda packet, **kwargs: None)
    result = await scanner.scan_port('10.0.0.1', 22, 0.01)
    assert result.status == PortStatus.OPEN
    assert result.reason == 'syn-ack received'
