import asyncio
import logging
import time
from dataclasses import replace

from scanner.core import ScanOrchestrator
from scanner.models import PortResult, PortStatus, ScanProtocol, ScanTechnique
from scanner.timing import AdaptiveTiming, TIMING_PROFILES


class RecordingScanner:
    effective_technique = ScanTechnique.TCP_CONNECT

    def __init__(self, status=PortStatus.CLOSED):
        self.timeouts = []
        self.status = status

    async def scan_port(self, host, port, timeout):
        self.timeouts.append(timeout)
        return PortResult(port=port, protocol=ScanProtocol.TCP, status=self.status, rtt=0.001)


class ConcurrencyScanner:
    """Records how many probes were in flight at the same time."""

    effective_technique = ScanTechnique.TCP_CONNECT

    def __init__(self, status=PortStatus.CLOSED, delay=0.0):
        self.status = status
        self.delay = delay
        self.calls = []
        self.active = 0
        self.peak = 0

    async def scan_port(self, host, port, timeout):
        self.calls.append((host, port))
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            await asyncio.sleep(self.delay)
        finally:
            self.active -= 1
        return PortResult(port=port, protocol=ScanProtocol.TCP, status=self.status, rtt=0.001)


async def test_fixed_timeout_overrides_the_timing_profile():
    orchestrator = ScanOrchestrator(targets=["127.0.0.1"], ports=[1, 2, 3], timing_level=3,
                                    show_progress=False, timeout=0.25)
    fake = RecordingScanner()
    orchestrator.scanner = fake
    await orchestrator.scan()
    assert fake.timeouts and all(t == 0.25 for t in fake.timeouts)


async def test_timeout_follows_the_timing_profile_by_default():
    orchestrator = ScanOrchestrator(targets=["127.0.0.1"], ports=[1], timing_level=4, show_progress=False)
    fake = RecordingScanner()
    orchestrator.scanner = fake
    await orchestrator.scan()
    assert fake.timeouts == [TIMING_PROFILES[4].initial_timeout]


async def test_host_delay_is_applied_once_per_host_not_once_per_port():
    """Regression: -T2 used to sleep host_delay before every single port probe."""
    profile = TIMING_PROFILES[2]
    orchestrator = ScanOrchestrator(targets=["127.0.0.1"], ports=[1, 2, 3, 4], timing_level=2,
                                    show_progress=False)
    orchestrator.scanner = RecordingScanner()
    started = time.perf_counter()
    await orchestrator.scan()
    elapsed = time.perf_counter() - started
    assert elapsed < profile.host_delay * 2, f"took {elapsed:.2f}s, expected about one host delay"
    assert elapsed >= profile.host_delay * 0.9


async def test_report_records_the_technique_that_actually_ran():
    orchestrator = ScanOrchestrator(targets=["127.0.0.1"], ports=[1], timing_level=4, show_progress=False)
    orchestrator.scanner = RecordingScanner()
    orchestrator.effective_technique = ScanTechnique.TCP_CONNECT
    report = await orchestrator.scan()
    assert report.technique == ScanTechnique.TCP_CONNECT


async def test_unresolvable_target_produces_an_empty_report():
    orchestrator = ScanOrchestrator(targets=["this-host-does-not-exist.invalid"], ports=[1],
                                    timing_level=4, show_progress=False)
    orchestrator.scanner = RecordingScanner()
    report = await orchestrator.scan()
    assert report.hosts == {}
    assert report.end_time is not None


def test_adaptive_timeout_clamps_to_the_profile():
    profile = TIMING_PROFILES[4]
    tracker = AdaptiveTiming(profile)
    assert tracker.get_timeout() == profile.initial_timeout
    tracker.update_rtt(0.001)
    assert tracker.get_timeout() >= profile.min_timeout
    tracker.update_rtt(30.0)
    assert tracker.get_timeout() <= profile.max_timeout


def test_a_scan_far_above_the_old_probe_ceiling_is_accepted():
    """Regression: 2000 targets x 200 ports used to raise before it started.

    A big run should be slow, not fatal. Nothing is materialised per probe, so
    constructing the scan costs nothing and the workers bound the rest.
    """
    targets = [f'10.0.{i // 250}.{i % 250 + 1}' for i in range(2000)]
    orchestrator = ScanOrchestrator(targets=targets, ports=list(range(1, 200)), show_progress=False)
    assert orchestrator.worker_count(2000 * 199) == TIMING_PROFILES[3].max_parallel


async def test_concurrency_is_capped_by_the_timing_profile_not_by_the_probe_count():
    orchestrator = ScanOrchestrator(targets=['127.0.0.1'], ports=list(range(1, 121)), timing_level=3,
                                    show_progress=False)
    fake = ConcurrencyScanner()
    orchestrator.scanner = fake
    report = await orchestrator.scan()
    assert len(fake.calls) == 120
    assert len(report.hosts['127.0.0.1'].ports) == 120
    assert fake.peak <= TIMING_PROFILES[3].max_parallel
    assert fake.peak > 1, 'the probes ran one at a time'


async def test_paranoid_timing_runs_one_probe_at_a_time():
    orchestrator = ScanOrchestrator(targets=['127.0.0.1'], ports=list(range(1, 21)), timing_level=0,
                                    show_progress=False)
    orchestrator.timing_profile = replace(TIMING_PROFILES[0], host_delay=0.0)
    fake = ConcurrencyScanner()
    orchestrator.scanner = fake
    await orchestrator.scan()
    assert fake.peak == 1


async def test_a_run_with_no_ports_still_completes():
    orchestrator = ScanOrchestrator(targets=['127.0.0.1'], ports=[], show_progress=False)
    orchestrator.scanner = ConcurrencyScanner()
    report = await orchestrator.scan()
    assert report.hosts['127.0.0.1'].ports == []
    assert report.end_time is not None


async def test_hostname_and_its_address_are_scanned_once(caplog):
    """Regression: the host was probed twice and the second run of results
    overwrote the first, so the report could pair one host's ports with the
    other's hostname."""
    orchestrator = ScanOrchestrator(targets=['127.0.0.1', 'localhost'], ports=[80, 443], timing_level=4,
                                    show_progress=False)
    fake = ConcurrencyScanner()
    orchestrator.scanner = fake
    with caplog.at_level(logging.WARNING):
        report = await orchestrator.scan()
    assert sorted(fake.calls) == [('127.0.0.1', 80), ('127.0.0.1', 443)]
    assert list(report.hosts) == ['127.0.0.1']
    assert report.hosts['127.0.0.1'].hostname == 'localhost'
    assert 'scanning 127.0.0.1 once' in caplog.text


async def test_report_ports_are_sorted_even_though_they_finish_out_of_order():
    class SlowFirst(ConcurrencyScanner):
        async def scan_port(self, host, port, timeout):
            await asyncio.sleep(0.02 if port == 1 else 0)
            return await super().scan_port(host, port, timeout)

    orchestrator = ScanOrchestrator(targets=['127.0.0.1'], ports=[3, 1, 2], timing_level=4,
                                    show_progress=False)
    orchestrator.scanner = SlowFirst()
    report = await orchestrator.scan()
    assert [r.port for r in report.hosts['127.0.0.1'].ports] == [1, 2, 3]


class FakeDetector:

    def __init__(self, delay=0.0, explode_on=None):
        self.delay = delay
        self.explode_on = explode_on
        self.active = 0
        self.peak = 0
        self.seen = []
        self.timeouts = []

    async def detect(self, host, port_result, timeout=3.0):
        self.timeouts.append(timeout)
        self.active += 1
        self.peak = max(self.peak, self.active)
        try:
            await asyncio.sleep(self.delay)
            if self.explode_on is not None and port_result.port == self.explode_on:
                raise RuntimeError('boom')
            port_result.service_name = 'fake-service'
            self.seen.append(port_result.port)
            return port_result
        finally:
            self.active -= 1


async def test_service_detection_runs_several_ports_at_once():
    ports = list(range(100, 116))
    orchestrator = ScanOrchestrator(targets=['127.0.0.1'], ports=ports, timing_level=4,
                                    show_progress=False, service_detection=True)
    orchestrator.scanner = ConcurrencyScanner(status=PortStatus.OPEN)
    detector = FakeDetector(delay=0.05)
    orchestrator._detector = detector
    started = time.perf_counter()
    report = await orchestrator.scan()
    elapsed = time.perf_counter() - started
    assert len(detector.seen) == 16
    assert detector.peak > 1, 'detection ran one port at a time'
    assert elapsed < 16 * 0.05, f'16 ports at 0.05s each took {elapsed:.2f}s, so they ran sequentially'
    assert all(result.service_name == 'fake-service' for result in report.hosts['127.0.0.1'].ports)


async def test_one_port_blowing_up_in_detection_does_not_lose_the_others():
    orchestrator = ScanOrchestrator(targets=['127.0.0.1'], ports=[100, 101, 102], timing_level=4,
                                    show_progress=False, service_detection=True)
    orchestrator.scanner = ConcurrencyScanner(status=PortStatus.OPEN)
    orchestrator._detector = FakeDetector(explode_on=101)
    report = await orchestrator.scan()
    names = {result.port: result.service_name for result in report.hosts['127.0.0.1'].ports}
    assert names[100] == 'fake-service'
    assert names[101] == 'unknown'
    assert names[102] == 'fake-service'


async def test_detection_gets_a_service_timeout_not_the_port_probe_timeout():
    """Regression: detection reused the RTT-derived probe timeout, which lands
    near 0.1s at -T4, so a service that took 400ms to speak was reported
    unknown."""
    orchestrator = ScanOrchestrator(targets=['127.0.0.1'], ports=[2000], timing_level=4,
                                    show_progress=False, service_detection=True)
    orchestrator.scanner = ConcurrencyScanner(status=PortStatus.OPEN)
    detector = FakeDetector()
    orchestrator._detector = detector
    await orchestrator.scan()
    assert orchestrator.detection_timeout == TIMING_PROFILES[4].max_timeout
    assert detector.timeouts == [TIMING_PROFILES[4].max_timeout]


async def test_a_fixed_timeout_also_applies_to_detection():
    orchestrator = ScanOrchestrator(targets=['127.0.0.1'], ports=[2000], timing_level=3,
                                    show_progress=False, service_detection=True, timeout=0.25)
    orchestrator.scanner = ConcurrencyScanner(status=PortStatus.OPEN)
    detector = FakeDetector()
    orchestrator._detector = detector
    await orchestrator.scan()
    assert detector.timeouts == [0.25]
