import asyncio
import logging
import socket
import time
from typing import Optional, Tuple
from . import BaseScanner
from ..models import PortResult, PortStatus, ScanProtocol, ScanTechnique
logger = logging.getLogger(__name__)
try:
    from scapy.all import IP, TCP, ICMP, sr1, send, RandShort
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

SYN_FLAG = 0x02
ACK_FLAG = 0x10
RST_FLAG = 0x04
SYN_ACK = SYN_FLAG | ACK_FLAG


def check_raw_socket_privilege() -> bool:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        sock.close()
        return True
    except PermissionError:
        return False
    except OSError as e:
        logger.debug(f'Raw socket check failed with OS error: {e}')
        return False


def syn_capture_filter(port: int) -> str:
    """The BPF filter for one SYN probe's reply.

    Without a filter scapy copies every packet on the interface up to Python
    and discards the ones it did not want, which on a busy link is most of what
    a SYN scan costs. The ICMP term stays because a closed port answers with an
    ICMP unreachable, and that is what tells closed apart from filtered.
    """
    return f'tcp port {port} or icmp'


def _is_self_connection(writer) -> bool:
    """True when a loopback connect() met one of our own outbound sockets.

    On 127.0.0.0/8 the kernel can complete a TCP simultaneous open between two
    of the scanner's own sockets, which looks exactly like an open port. The
    local and remote address of such a socket are identical.
    """
    try:
        local = writer.get_extra_info('sockname')
        peer = writer.get_extra_info('peername')
    except Exception:
        return False
    if not local or not peer:
        return False
    return local[0] == peer[0] and local[1] == peer[1]


def classify_syn_response(response, port: int, sport: int) -> Optional[Tuple[PortStatus, str]]:
    """Decide what a packet received while waiting for a SYN-ACK means.

    Returns None when the packet is not part of this probe. ``sr1`` hands back
    whatever arrives first, and on a busy host that is often a packet from
    some other conversation; treating it as an answer is how a SYN scan
    invents open ports.
    """
    if response is None:
        return None
    if response.haslayer(TCP):
        tcp_layer = response.getlayer(TCP)
        if tcp_layer.sport != port or tcp_layer.dport != sport:
            return None
        flags = int(tcp_layer.flags)
        if flags & SYN_ACK == SYN_ACK:
            return (PortStatus.OPEN, 'syn-ack received')
        if flags & RST_FLAG:
            return (PortStatus.CLOSED, 'rst received')
        return None
    if response.haslayer(ICMP):
        icmp_layer = response.getlayer(ICMP)
        if icmp_layer.type == 3:
            return (PortStatus.FILTERED, f'icmp destination unreachable (type {icmp_layer.type}, code {icmp_layer.code})')
    return None


class TCPConnectScanner(BaseScanner):

    effective_technique = ScanTechnique.TCP_CONNECT

    def __init__(self, retries: int=1):
        self.retries = retries

    async def scan_port(self, host: str, port: int, timeout: float) -> PortResult:
        attempt = 0
        rtt: Optional[float] = None
        status = PortStatus.FILTERED
        reason = 'timeout'
        while attempt <= self.retries:
            attempt += 1
            start_time = time.perf_counter()
            try:
                conn = asyncio.open_connection(host, port)
                reader, writer = await asyncio.wait_for(conn, timeout=timeout)
                rtt = time.perf_counter() - start_time
                if _is_self_connection(writer):
                    status = PortStatus.CLOSED
                    reason = 'self-connection (own ephemeral socket)'
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:
                        pass
                    break
                status = PortStatus.OPEN
                reason = 'connection established'
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
                break
            except asyncio.TimeoutError:
                rtt = time.perf_counter() - start_time
                status = PortStatus.FILTERED
                reason = f'timeout (attempt {attempt}/{self.retries + 1})'
                continue
            except ConnectionRefusedError:
                rtt = time.perf_counter() - start_time
                status = PortStatus.CLOSED
                reason = 'connection refused'
                break
            except OSError as e:
                rtt = time.perf_counter() - start_time
                status = PortStatus.FILTERED
                reason = str(e)
                break
            except Exception as e:
                rtt = time.perf_counter() - start_time
                status = PortStatus.FILTERED
                reason = f'error: {str(e)}'
                break
        return PortResult(port=port, protocol=ScanProtocol.TCP, status=status, rtt=rtt, reason=reason)


class TCPSYNScanner(BaseScanner):

    def __init__(self, retries: int=1):
        self.retries = retries
        self.has_scapy = SCAPY_AVAILABLE
        self.has_privilege = check_raw_socket_privilege()
        self.fallback_scanner = TCPConnectScanner(retries=retries)
        self.use_capture_filter = True
        self.effective_technique = ScanTechnique.TCP_SYN if (self.has_scapy and self.has_privilege) else ScanTechnique.TCP_CONNECT
        if not self.has_scapy:
            logger.warning('Scapy is not installed. SYN scan will fallback to TCP Connect scan.')
        elif not self.has_privilege:
            logger.warning('Elevated privileges/raw socket permissions not available. SYN scan will fallback to TCP Connect scan.')

    async def scan_port(self, host: str, port: int, timeout: float) -> PortResult:
        if not self.has_scapy or not self.has_privilege:
            return await self.fallback_scanner.scan_port(host, port, timeout)
        attempt = 0
        rtt: Optional[float] = None
        status = PortStatus.FILTERED
        reason = 'no response'
        while attempt <= self.retries:
            attempt += 1
            start_time = time.perf_counter()
            # A concrete port, not the RandShort field: the field re-randomises
            # every time it is read, so the reply would be compared against a
            # different number than the one that went on the wire, and every
            # answer would be discarded.
            sport = int(RandShort())
            try:
                response = await asyncio.to_thread(self._scapy_syn_probe, host, port, timeout, sport)
                rtt = time.perf_counter() - start_time
                classified = classify_syn_response(response, port, sport)
                if classified is None:
                    status = PortStatus.FILTERED
                    reason = f'no response (timeout after {attempt} attempts)'
                    continue
                status, reason = classified
                if status == PortStatus.OPEN:
                    ack = int(response.getlayer(TCP).ack)
                    await asyncio.to_thread(self._scapy_send_rst, host, port, sport, ack)
                break
            except Exception as e:
                rtt = time.perf_counter() - start_time
                status = PortStatus.FILTERED
                reason = f'scapy error: {str(e)}'
                break
        return PortResult(port=port, protocol=ScanProtocol.TCP, status=status, rtt=rtt, reason=reason)

    def _scapy_syn_probe(self, host: str, port: int, timeout: float, sport: int):
        packet = IP(dst=host) / TCP(sport=sport, dport=port, flags='S')
        if self.use_capture_filter:
            try:
                return sr1(packet, timeout=timeout, verbose=0, filter=syn_capture_filter(port))
            except Exception as e:
                # A BPF filter needs libpcap, or Npcap on Windows. Losing the
                # filter is better than losing the scan, so drop it for the rest
                # of the run and probe again rather than reporting a dead port.
                logger.debug(f'Capture filter unavailable ({e}); continuing without one')
                self.use_capture_filter = False
        return sr1(packet, timeout=timeout, verbose=0)

    def _scapy_send_rst(self, host: str, port: int, sport: int, seq: int) -> None:
        """Tear the half-open connection down.

        The RST has to carry the sequence number the server expects, which is
        the acknowledgement it just sent; a RST with seq 0 is often ignored and
        leaves the handshake sitting in the target's connection table.
        """
        rst_packet = IP(dst=host) / TCP(sport=sport, dport=port, flags='R', seq=seq)
        send(rst_packet, verbose=0)
