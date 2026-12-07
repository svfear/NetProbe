"""The batched SYN path.

Each sr() call opens its own capture socket, compiles and attaches a filter,
starts a sniffer thread and tears it all down again. Paying that per port is
what made a SYN scan about eleven times slower than a connect scan over the
same range; paying it once per chunk is the fix. The raw-socket calls
themselves need root, so what is tested here is the packet building, the answer
mapping, the teardown, and the fallbacks, against a fake sr()/send().
"""
import asyncio
from dataclasses import replace

import pytest
from scapy.all import IP, TCP

from scanner.core import ScanOrchestrator
from scanner.models import PortResult, PortStatus, ScanProtocol, ScanTechnique
from scanner.scanners import tcp as tcp_module
from scanner.scanners.tcp import TCPSYNScanner
from scanner.timing import TIMING_PROFILES


def privileged_scanner():
    scanner = TCPSYNScanner()
    scanner.has_scapy = True
    scanner.has_privilege = True
    return scanner


def answer_to(sent_packet, flags, ack=0):
    reply = IP(src="10.0.0.1", dst="127.0.0.1") / TCP(sport=int(sent_packet[TCP].dport),
                                                     dport=int(sent_packet[TCP].sport),
                                                     flags=flags, ack=ack)
    reply.time = float(sent_packet.time) + 0.02
    return reply


def test_the_batch_filter_covers_a_contiguous_chunk():
    assert tcp_module.syn_batch_capture_filter([1, 2, 3, 4]) == "tcp portrange 1-4 or icmp"
    assert tcp_module.syn_batch_capture_filter([22, 80, 443]) == "tcp or icmp"
    assert tcp_module.syn_batch_capture_filter([]) == "tcp or icmp"


def test_a_batched_probe_maps_answers_back_to_their_ports(monkeypatch):
    sent_rsts = []
    filters = []

    def fake_sr(packets, timeout=None, verbose=0, filter=None):
        filters.append(filter)
        answers = []
        for packet in packets:
            packet.time = 1.0
            port = int(packet[TCP].dport)
            if port == 22:
                answers.append((packet, answer_to(packet, "SA", ack=99)))
            elif port == 80:
                answers.append((packet, answer_to(packet, "RA")))
        return answers, []

    monkeypatch.setattr(tcp_module, "sr", fake_sr)
    monkeypatch.setattr(tcp_module, "send", lambda packets, **kwargs: sent_rsts.extend(packets))

    results = privileged_scanner()._scapy_syn_batch("10.0.0.1", [22, 80, 443], 1.0)

    assert results[22].status == PortStatus.OPEN
    assert results[22].reason == "syn-ack received"
    assert results[80].status == PortStatus.CLOSED
    assert results[443].status == PortStatus.FILTERED
    assert "no response" in results[443].reason
    assert results[22].rtt is not None and abs(results[22].rtt - 0.02) < 1e-6
    assert filters[0] == "tcp or icmp"
    assert len(sent_rsts) == 1
    assert int(sent_rsts[0][TCP].dport) == 22
    assert int(sent_rsts[0][TCP].seq) == 99


def test_a_batched_probe_ignores_packets_from_another_conversation(monkeypatch):
    """A reply on a different port pair is not an answer to this probe."""
    def fake_sr(packets, timeout=None, verbose=0, filter=None):
        packet = packets[0]
        packet.time = 1.0
        stranger = IP(src="10.0.0.9") / TCP(sport=1234, dport=5678, flags="SA")
        stranger.time = 1.01
        return [(packet, stranger)], []

    monkeypatch.setattr(tcp_module, "sr", fake_sr)
    monkeypatch.setattr(tcp_module, "send", lambda packets, **kwargs: None)

    results = privileged_scanner()._scapy_syn_batch("10.0.0.1", [22], 0.1)
    assert results[22].status == PortStatus.FILTERED


def test_an_icmp_unreachable_is_reported_as_filtered(monkeypatch):
    from scapy.all import ICMP

    def fake_sr(packets, timeout=None, verbose=0, filter=None):
        packet = packets[0]
        packet.time = 1.0
        reply = IP(src="10.0.0.1") / ICMP(type=3, code=13)
        reply.time = 1.01
        return [(packet, reply)], []

    monkeypatch.setattr(tcp_module, "sr", fake_sr)
    monkeypatch.setattr(tcp_module, "send", lambda packets, **kwargs: None)
    results = privileged_scanner()._scapy_syn_batch("10.0.0.1", [22], 0.1)
    assert results[22].status == PortStatus.FILTERED
    assert "unreachable" in results[22].reason


def test_the_filter_is_dropped_when_bpf_cannot_be_compiled(monkeypatch):
    calls = []

    def fake_sr(packets, timeout=None, verbose=0, filter=None):
        calls.append(filter)
        if filter is not None:
            raise OSError("cannot compile filter")
        return [], list(packets)

    monkeypatch.setattr(tcp_module, "sr", fake_sr)
    scanner = privileged_scanner()
    scanner._scapy_syn_batch("10.0.0.1", [22], 0.1)
    assert calls[0] is not None
    assert calls[1] is None
    assert scanner.use_capture_filter is False


def test_a_batched_probe_without_privilege_falls_back_per_port(monkeypatch):
    scanner = TCPSYNScanner()
    scanner.has_scapy = False
    scanner.has_privilege = False
    calls = []

    async def fake_scan_port(host, port, timeout):
        calls.append(port)
        return PortResult(port=port, protocol=ScanProtocol.TCP, status=PortStatus.CLOSED)

    scanner.fallback_scanner.scan_port = fake_scan_port
    results = asyncio.run(scanner.scan_ports("127.0.0.1", [1, 2], 1.0))
    assert calls == [1, 2]
    assert set(results) == {1, 2}


class BatchScanner:
    effective_technique = ScanTechnique.TCP_SYN
    batch_size = 256

    def __init__(self, explode=False):
        self.explode = explode
        self.chunks = []
        self.per_port = 0

    async def scan_ports(self, host, ports, timeout):
        self.chunks.append(list(ports))
        if self.explode:
            raise OSError("no libpcap")
        return {port: PortResult(port=port, protocol=ScanProtocol.TCP, status=PortStatus.CLOSED) for port in ports}

    async def scan_port(self, host, port, timeout):
        self.per_port += 1
        return PortResult(port=port, protocol=ScanProtocol.TCP, status=PortStatus.CLOSED)


def syn_orchestrator(ports, **kwargs):
    return ScanOrchestrator(targets=["127.0.0.1"], ports=ports, technique=ScanTechnique.TCP_SYN,
                            timing_level=4, show_progress=False, **kwargs)


async def test_the_orchestrator_hands_ports_to_the_scanner_in_chunks():
    orchestrator = syn_orchestrator(list(range(1, 601)))
    fake = BatchScanner()
    orchestrator.scanner = fake
    report = await orchestrator.scan()
    assert sum(len(chunk) for chunk in fake.chunks) == 600
    assert sorted(port for chunk in fake.chunks for port in chunk) == list(range(1, 601))
    assert all(len(chunk) <= 256 for chunk in fake.chunks)
    assert len(report.hosts["127.0.0.1"].ports) == 600


async def test_a_failing_batch_falls_back_to_one_port_at_a_time():
    orchestrator = syn_orchestrator([1, 2, 3])
    fake = BatchScanner(explode=True)
    orchestrator.scanner = fake
    report = await orchestrator.scan()
    assert fake.per_port == 3
    assert len(report.hosts["127.0.0.1"].ports) == 3


async def test_a_rate_limit_turns_batching_off():
    """A rate limit is a deliberate slowdown; batching would defeat it."""
    orchestrator = syn_orchestrator([1, 2, 3], rate_limit=1000)
    fake = BatchScanner()
    orchestrator.scanner = fake
    await orchestrator.scan()
    assert fake.chunks == []
    assert fake.per_port == 3


async def test_the_no_syn_batch_flag_turns_batching_off():
    orchestrator = syn_orchestrator([1, 2, 3], syn_batch=False)
    fake = BatchScanner()
    orchestrator.scanner = fake
    await orchestrator.scan()
    assert fake.chunks == []
    assert fake.per_port == 3


async def test_a_chunk_missing_a_port_still_reports_that_port():
    class ShortBatch(BatchScanner):
        async def scan_ports(self, host, ports, timeout):
            self.chunks.append(list(ports))
            return {port: PortResult(port=port, protocol=ScanProtocol.TCP, status=PortStatus.CLOSED) for port in ports[:-1]}

    orchestrator = syn_orchestrator([1, 2, 3])
    orchestrator.scanner = ShortBatch()
    report = await orchestrator.scan()
    by_port = {result.port: result for result in report.hosts["127.0.0.1"].ports}
    assert sorted(by_port) == [1, 2, 3]
    assert by_port[3].status == PortStatus.FILTERED
    assert "no result" in by_port[3].reason


async def test_a_paranoid_profile_keeps_batching_off():
    """-T0 and -T1 asked for one or five probes in flight; a 256-packet burst
    would ignore that."""
    orchestrator = ScanOrchestrator(targets=["127.0.0.1"], ports=[1, 2, 3], technique=ScanTechnique.TCP_SYN,
                                    timing_level=1, show_progress=False)
    # -T1 also sleeps between hosts; that is not what this test is about.
    orchestrator.timing_profile = replace(TIMING_PROFILES[1], host_delay=0.0)
    fake = BatchScanner()
    orchestrator.scanner = fake
    await orchestrator.scan()
    assert fake.chunks == []
    assert fake.per_port == 3
