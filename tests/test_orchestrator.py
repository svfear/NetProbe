import time

import pytest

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


def test_the_probe_limit_is_enforced():
    """Regression: a mistyped CIDR expanded into a task list that took the
    machine down instead of reporting an error."""
    with pytest.raises(ValueError) as excinfo:
        ScanOrchestrator(targets=['10.0.0.1'] * 2000, ports=list(range(1, 200)), show_progress=False)
    assert 'above the' in str(excinfo.value)
