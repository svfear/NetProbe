import asyncio
import logging
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from .models import HostResult, PortResult, PortStatus, ScanProtocol, ScanReport, ScanTechnique
from .scanners.tcp import TCPConnectScanner, TCPSYNScanner
from .scanners.udp import UDPScanner
from .services.detector import ServiceDetector
from .timing import AdaptiveTiming, TIMING_PROFILES
try:
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeRemainingColumn
    HAS_RICH = True
except ImportError:
    HAS_RICH = False
logger = logging.getLogger(__name__)

# A run costs what its concurrency costs, not what its target x port product
# costs: probes are pulled from a bounded queue by a fixed pool of workers, so
# memory stays flat however many probes the command asks for. Above this many
# probes the CLI says so before the scan starts, because "this will take hours"
# is worth knowing up front rather than discovering.
LARGE_SCAN_WARNING = 1000000

# Each detection opens a handful of short-lived connections per port, so it runs
# at a lower ceiling than the port probes do. -T0 keeps it at one, which is the
# whole point of -T0.
SERVICE_DETECTION_CEILING = 16

class TokenBucketRateLimiter:

    def __init__(self, rate: float):
        self.rate = rate
        self.capacity = rate
        self.tokens = rate
        self.last_update = time.perf_counter()
        self.lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self.lock:
            now = time.perf_counter()
            elapsed = now - self.last_update
            self.last_update = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            if self.tokens < 1.0:
                sleep_time = (1.0 - self.tokens) / self.rate
                await asyncio.sleep(sleep_time)
                now = time.perf_counter()
                elapsed = now - self.last_update
                self.last_update = now
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.tokens -= 1.0

class ScanOrchestrator:

    def __init__(self, targets: List[str], ports: List[int], technique: ScanTechnique=ScanTechnique.TCP_CONNECT, timing_level: int=3, rate_limit: Optional[float]=None, retries: int=1, show_progress: bool=True, service_detection: bool=False, tls_inspection: bool=False, timeout: Optional[float]=None, syn_batch: bool=True):
        self.targets = targets
        self.ports = ports
        self.technique = technique
        self.timeout_override = timeout
        self.syn_batch = syn_batch
        self.timing_profile = TIMING_PROFILES[timing_level]
        self.rate_limit = rate_limit
        self.retries = retries
        self.show_progress = show_progress and HAS_RICH
        self.service_detection = service_detection
        self.tls_inspection = tls_inspection
        self.limiter = TokenBucketRateLimiter(rate_limit) if rate_limit else None
        if technique == ScanTechnique.TCP_CONNECT:
            self.scanner = TCPConnectScanner(retries=retries)
        elif technique == ScanTechnique.TCP_SYN:
            self.scanner = TCPSYNScanner(retries=retries)
        elif technique == ScanTechnique.UDP:
            self.scanner = UDPScanner(retries=retries)
        else:
            raise ValueError(f'Unknown scan technique: {technique}')
        self.effective_technique = getattr(self.scanner, 'effective_technique', technique)
        self._detector: Optional[ServiceDetector] = None

    @property
    def max_parallel(self) -> int:
        return max(1, self.timing_profile.max_parallel)

    @property
    def service_concurrency(self) -> int:
        return max(1, min(self.max_parallel, SERVICE_DETECTION_CEILING))

    def worker_count(self, total_probes: int) -> int:
        """How many probes may be in flight at once.

        The timing profile sets the ceiling; a scan with fewer probes than that
        only needs one worker per probe, and an empty scan still needs one so
        the queue has somebody to drain it.
        """
        return max(1, min(self.max_parallel, total_probes))

    def _get_detector(self) -> ServiceDetector:
        if self._detector is None:
            self._detector = ServiceDetector(tls_enabled=self.tls_inspection)
        return self._detector

    async def _resolve_target(self, target: str) -> Optional[str]:
        try:
            loop = asyncio.get_running_loop()
            addrinfo = await loop.getaddrinfo(target, None, family=socket.AF_INET, proto=socket.IPPROTO_TCP)
            for family, type, proto, canonname, sockaddr in addrinfo:
                return sockaddr[0]
        except Exception as e:
            logger.debug(f'Failed to resolve target hostname {target}: {e}')
        return None

    async def _resolve_targets(self) -> Dict[str, Optional[str]]:
        """Map each distinct address to the name it was reached by, once.

        `netprobe 10.0.0.5 router.lan` used to scan the same host twice and let
        the second run of results overwrite the first, so the report could show
        one host's ports with the other's hostname. Two targets that resolve to
        one address are one host, and it is scanned once.
        """
        resolved: Dict[str, Optional[str]] = {}
        first_seen: Dict[str, str] = {}
        for target in self.targets:
            ip = await self._resolve_target(target)
            if not ip:
                logger.error(f'Could not resolve target: {target}. Skipping.')
                continue
            if ip in resolved:
                logger.warning(f'Target {target} resolves to {ip}, which is already being scanned as {first_seen[ip]}; scanning {ip} once.')
                if resolved[ip] is None and target != ip:
                    resolved[ip] = target
                continue
            resolved[ip] = target if target != ip else None
            first_seen[ip] = target
        return resolved

    async def scan(self, command_line: str='') -> ScanReport:
        report = ScanReport(targets=self.targets, ports=self.ports, technique=self.effective_technique, command_line=command_line)
        logger.info(f'Starting {report.technique.value} scan against {len(self.targets)} target(s)...')
        resolved = await self._resolve_targets()
        if not resolved:
            report.end_time = datetime.now(timezone.utc)
            return report
        for ip, hostname in resolved.items():
            report.hosts[ip] = HostResult(ip=ip, hostname=hostname)
        timing_trackers = {ip: AdaptiveTiming(self.timing_profile) for ip in resolved}
        host_gates = {ip: asyncio.Lock() for ip in resolved}
        host_started = {ip: False for ip in resolved}
        total_probes = len(resolved) * len(self.ports)
        # A chunk of probes is a burst, so a profile that asked for one or five
        # things in flight at a time keeps the one-port-at-a-time path.
        batch_size = getattr(self.scanner, 'batch_size', 0) if (self.syn_batch and self.limiter is None and (self.timing_profile.max_parallel >= 8)) else 0
        if batch_size > 0:
            units: List[Tuple[str, Any]] = [(ip, self.ports[index:index + batch_size]) for ip in resolved for index in range(0, len(self.ports), batch_size)]
            logger.debug(f'Batched scan: {len(units)} chunk(s) of up to {batch_size} port(s)')
        else:
            units = [(ip, port) for ip in resolved for port in self.ports]
        workers = self.worker_count(max(len(units), 1))
        queue: asyncio.Queue = asyncio.Queue(maxsize=workers * 2)

        async def scan_one(ip: str, port: int) -> None:
            tracker = timing_trackers[ip]
            if self.limiter:
                await self.limiter.wait()
            if self.timing_profile.host_delay > 0 and not host_started[ip]:
                async with host_gates[ip]:
                    if not host_started[ip]:
                        host_started[ip] = True
                        await asyncio.sleep(self.timing_profile.host_delay)
            timeout = self.timeout_override if self.timeout_override is not None else tracker.get_timeout()
            logger.debug(f'Scanning {ip}:{port} with timeout {timeout:.2f}s')
            result = await self.scanner.scan_port(ip, port, timeout)
            if result.rtt is not None and result.status == PortStatus.OPEN:
                new_timeout = tracker.update_rtt(result.rtt)
                logger.debug(f'RTT for {ip}:{port} was {result.rtt:.4f}s. New timeout: {new_timeout:.2f}s')
            report.hosts[ip].ports.append(result)

        async def scan_chunk(ip: str, ports: List[int]) -> None:
            """One scanner call covers a whole chunk of ports.

            A SYN probe that opens its own capture socket per port pays that
            setup a thousand times; this pays it once per chunk. Any failure
            falls back to the one-port-at-a-time path rather than reporting the
            chunk as filtered.
            """
            tracker = timing_trackers[ip]
            if self.timing_profile.host_delay > 0 and (not host_started[ip]):
                async with host_gates[ip]:
                    if not host_started[ip]:
                        host_started[ip] = True
                        await asyncio.sleep(self.timing_profile.host_delay)
            timeout = self.timeout_override if self.timeout_override is not None else tracker.get_timeout()
            logger.debug(f'Scanning {ip} ports {ports[0]}-{ports[-1]} ({len(ports)}) with timeout {timeout:.2f}s')
            try:
                results = await self.scanner.scan_ports(ip, ports, timeout)
            except Exception as e:
                logger.debug(f'Batched probe of {ip} failed ({e}); falling back to one port at a time')
                for port in ports:
                    await scan_one(ip, port)
                return
            for port in sorted(ports):
                result = results.get(port)
                if result is None:
                    result = PortResult(port=port, protocol=ScanProtocol.TCP, status=PortStatus.FILTERED, reason='no result from the batched probe')
                if result.rtt is not None and result.status == PortStatus.OPEN:
                    tracker.update_rtt(result.rtt)
                report.hosts[ip].ports.append(result)

        async def worker(progress_task_id: Optional[Any]=None, progress_bar: Optional[Any]=None) -> None:
            while True:
                item = await queue.get()
                unit: Any = None
                try:
                    if item is None:
                        return
                    ip, unit = item
                    if batch_size > 0:
                        await scan_chunk(ip, unit)
                    else:
                        await scan_one(ip, unit)
                finally:
                    queue.task_done()
                    if item is not None and progress_bar is not None and (progress_task_id is not None):
                        progress_bar.update(progress_task_id, advance=len(unit) if batch_size > 0 else 1)

        async def feed() -> None:
            for item in units:
                await queue.put(item)
            for _ in range(workers):
                await queue.put(None)

        if self.show_progress:
            with Progress(SpinnerColumn(), TextColumn('[progress.description]{task.description}'), BarColumn(bar_width=40), TaskProgressColumn(), TimeRemainingColumn()) as progress:
                p_task = progress.add_task('[cyan]Scanning ports...', total=total_probes)
                await asyncio.gather(feed(), *(worker(p_task, progress) for _ in range(workers)))
        else:
            await asyncio.gather(feed(), *(worker() for _ in range(workers)))
        # Ports arrive in completion order; a report that reshuffles between runs
        # is hard to diff, so sort before anything reads it.
        for host in report.hosts.values():
            host.ports.sort(key=lambda result: (result.protocol.value, result.port))
        if self.service_detection:
            open_results: List[Tuple[str, PortResult]] = []
            for ip, host in report.hosts.items():
                for port_result in host.ports:
                    if port_result.status == PortStatus.OPEN:
                        open_results.append((ip, port_result))
            if open_results:
                logger.info(f'Running service detection on {len(open_results)} open port(s)...')
                await self._detect_services(self._get_detector(), open_results)
        now = datetime.now(timezone.utc)
        report.end_time = now
        for host in report.hosts.values():
            host.end_time = now
        logger.info(f'Scan completed in {report.duration:.2f} seconds.')
        return report

    @property
    def detection_timeout(self) -> float:
        """How long a service is given to answer a detection probe.

        Not the port probe's timeout: that one is measured from how fast a host
        completes a handshake, so it lands at a tenth of a second on a fast
        network. A service that needs a moment to speak - a forked sshd, a TLS
        handshake, a busy HTTP server - would be dropped at that timeout and
        reported unknown. This is the profile's ceiling, which is what the
        maximum time for one attempt means.
        """
        if self.timeout_override is not None:
            return self.timeout_override
        return self.timing_profile.max_timeout

    async def _detect_services(self, detector: ServiceDetector, open_results: List[Tuple[str, PortResult]]) -> None:
        """Fingerprint the open ports with several probes in flight.

        Each port is independent and the detector keeps no shared state, so the
        only thing to bound is how many hosts are being touched at once. A port
        that blows up in detection is logged and skipped rather than taking the
        rest of the results with it.
        """
        semaphore = asyncio.Semaphore(self.service_concurrency)
        timeout = self.detection_timeout

        async def detect_one(ip: str, port_result: PortResult, progress_task_id: Optional[Any]=None, progress_bar: Optional[Any]=None) -> None:
            async with semaphore:
                try:
                    await detector.detect(ip, port_result, timeout=timeout)
                except Exception as e:
                    logger.debug(f'Service detection failed for {ip}:{port_result.port}: {e}')
                finally:
                    if progress_bar is not None and (progress_task_id is not None):
                        progress_bar.update(progress_task_id, advance=1)

        if self.show_progress:
            with Progress(SpinnerColumn(), TextColumn('[progress.description]{task.description}'), BarColumn(bar_width=40), TaskProgressColumn(), TimeRemainingColumn()) as progress:
                svc_task = progress.add_task('[green]Detecting services...', total=len(open_results))
                await asyncio.gather(*(detect_one(ip, port_result, svc_task, progress) for ip, port_result in open_results))
        else:
            await asyncio.gather(*(detect_one(ip, port_result) for ip, port_result in open_results))
