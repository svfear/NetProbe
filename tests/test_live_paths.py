"""The code paths that need a real peer, exercised against a real peer.

Every test here opens a socket on 127.0.0.1 and talks to a server this file
starts. That is the point: UDP probing, service detection and TLS inspection
were the parts of the tree that mocks cannot tell you are broken, and they were
the least covered.

The certificate pair in ``tests/data`` is a throwaway self-signed certificate
generated for these tests. It is not used anywhere else, it is not trusted by
anything, and one of its subject alternative names deliberately contains markup
so the sanitiser is exercised on a value that came off the wire.
"""
import asyncio
import os
import ssl

import pytest

from scanner.models import PortResult, PortStatus, ScanProtocol
from scanner.scanners.udp import UDPScanner
from scanner.services.detector import ServiceDetector
from scanner.services.tls_inspector import inspect_tls

DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
CERT_PATH = os.path.join(DATA_DIR, 'loopback-cert.pem')
KEY_PATH = os.path.join(DATA_DIR, 'loopback-key.pem')


class _UdpResponder(asyncio.DatagramProtocol):
    def __init__(self, reply):
        self.reply = reply
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if self.reply is not None:
            self.transport.sendto(self.reply, addr)


async def start_udp_server(reply):
    loop = asyncio.get_running_loop()
    transport, _protocol = await loop.create_datagram_endpoint(
        lambda: _UdpResponder(reply), local_addr=('127.0.0.1', 0))
    return transport, transport.get_extra_info('sockname')[1]


async def start_tcp_server(handler, port=0, ssl_context=None):
    server = await asyncio.start_server(handler, '127.0.0.1', port, ssl=ssl_context)
    return server, server.sockets[0].getsockname()[1]


def quiet_close(writer):
    try:
        writer.close()
    except Exception:
        pass


async def test_udp_port_that_answers_is_open():
    transport, port = await start_udp_server(b'banner from a real socket\r\n')
    try:
        result = await UDPScanner(retries=0).scan_port('127.0.0.1', port, timeout=1.0)
    finally:
        transport.close()
    assert result.status == PortStatus.OPEN
    assert result.protocol == ScanProtocol.UDP
    assert result.banner == 'banner from a real socket'
    assert result.rtt is not None and result.rtt >= 0


async def test_udp_banner_is_sanitised_before_it_reaches_the_model():
    """The reply is attacker-controlled text; it must not keep escapes."""
    transport, port = await start_udp_server(b'hello\r\nworld\x1b[2J\x07')
    try:
        result = await UDPScanner(retries=0).scan_port('127.0.0.1', port, timeout=1.0)
    finally:
        transport.close()
    # The escape byte is gone; the rest of the sequence is inert text once the
    # ESC that starts it is not there.
    assert result.banner == 'hello world[2J'
    assert '\x1b' not in result.banner and '\x07' not in result.banner


async def test_udp_port_that_says_nothing_is_open_filtered():
    transport, port = await start_udp_server(None)
    try:
        result = await UDPScanner(retries=0).scan_port('127.0.0.1', port, timeout=0.2)
    finally:
        transport.close()
    assert result.status == PortStatus.OPEN_FILTERED
    assert 'timeout' in result.reason


async def test_udp_port_with_nobody_listening_is_closed():
    transport, port = await start_udp_server(None)
    transport.close()
    # Give the endpoint's socket time to actually go away, or the probe reaches
    # a socket that is still bound and hears nothing.
    await asyncio.sleep(0.1)
    result = await UDPScanner(retries=0).scan_port('127.0.0.1', port, timeout=0.5)
    assert result.status == PortStatus.CLOSED
    assert 'unreachable' in result.reason


async def _ssh_handler(reader, writer):
    try:
        writer.write(b'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n')
        await writer.drain()
        await reader.read(64)
    except Exception:
        pass
    finally:
        quiet_close(writer)


async def test_detector_identifies_ssh_from_a_real_banner():
    server, port = await start_tcp_server(_ssh_handler)
    try:
        result = PortResult(port=port, protocol=ScanProtocol.TCP, status=PortStatus.OPEN)
        detected = await ServiceDetector(tls_enabled=False).detect('127.0.0.1', result, timeout=1.0)
    finally:
        server.close()
        await server.wait_closed()
    assert detected.service_name == 'ssh'
    assert detected.product == 'OpenSSH'
    assert detected.version == '9.6p1'
    assert detected.confidence >= 90


async def _http_handler(reader, writer):
    try:
        await asyncio.wait_for(reader.read(1024), timeout=1.0)
        writer.write(b'HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n')
        await writer.drain()
    except Exception:
        pass
    finally:
        quiet_close(writer)


HTTP_PROBE_PORTS = (8080, 8000, 8008, 8888, 3000, 5000, 9000)


async def test_detector_identifies_http_with_the_protocol_probe():
    """The HTTP probe is bound to specific ports, so this needs one of them."""
    server = port = None
    for candidate in HTTP_PROBE_PORTS:
        try:
            server, port = await start_tcp_server(_http_handler, port=candidate)
            break
        except OSError:
            continue
    if server is None:
        pytest.skip('every port the HTTP probe is bound to is in use on this machine')
    try:
        result = PortResult(port=port, protocol=ScanProtocol.TCP, status=PortStatus.OPEN)
        detected = await ServiceDetector(tls_enabled=False).detect('127.0.0.1', result, timeout=0.5)
    finally:
        server.close()
        await server.wait_closed()
    assert detected.service_name == 'http'
    assert detected.product == 'nginx'
    assert detected.version == '1.24.0'


async def _tls_handler(reader, writer):
    try:
        await reader.read(1)
    except Exception:
        pass
    finally:
        quiet_close(writer)


def _server_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT_PATH, KEY_PATH)
    return context


async def test_tls_inspection_reads_a_real_certificate():
    if getattr(ssl._ssl, '_test_decode_cert', None) is None:
        pytest.skip('this Python does not expose the stdlib certificate decoder')
    server, port = await start_tcp_server(_tls_handler, ssl_context=_server_context())
    try:
        info = await inspect_tls('127.0.0.1', port, timeout=2.0)
    finally:
        server.close()
        await server.wait_closed()
    assert info is not None
    assert 'CN=probe.local' in info.subject
    assert info.issuer.startswith('CN=probe.local')
    assert info.tls_version.startswith('TLS')
    assert info.cipher_suite
    assert 'DNS:probe.local' in info.sans
    assert 'DNS:<b>evil</b>' in info.sans


async def test_detector_falls_back_to_the_tls_stage_on_an_unknown_port():
    if getattr(ssl._ssl, '_test_decode_cert', None) is None:
        pytest.skip('this Python does not expose the stdlib certificate decoder')
    server, port = await start_tcp_server(_tls_handler, ssl_context=_server_context())
    try:
        result = PortResult(port=port, protocol=ScanProtocol.TCP, status=PortStatus.OPEN)
        detected = await ServiceDetector(tls_enabled=True).detect('127.0.0.1', result, timeout=0.5)
    finally:
        server.close()
        await server.wait_closed()
    assert detected.tls_info is not None
    assert detected.tls_info.tls_version.startswith('TLS')
    assert detected.service_name in {'ssl/tls', 'ssl/https'}


async def test_detector_leaves_a_closed_port_alone():
    transport, port = await start_udp_server(None)
    transport.close()
    result = PortResult(port=port, protocol=ScanProtocol.UDP, status=PortStatus.CLOSED)
    detected = await ServiceDetector(tls_enabled=True).detect('127.0.0.1', result, timeout=0.2)
    assert detected.service_name == 'unknown'
    assert detected.tls_info is None


async def _slow_ssh(reader, writer, delay):
    try:
        await asyncio.sleep(delay)
        writer.write(b'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n')
        await writer.drain()
        await reader.read(64)
    except Exception:
        pass
    finally:
        quiet_close(writer)


async def test_detector_waits_for_a_service_that_speaks_late():
    """A forked sshd takes a moment. Dropping it at the port probe's timeout
    reported a live SSH server as unknown."""
    server, port = await start_tcp_server(lambda r, w: _slow_ssh(r, w, 0.3))
    try:
        result = PortResult(port=port, protocol=ScanProtocol.TCP, status=PortStatus.OPEN)
        detected = await ServiceDetector(tls_enabled=False).detect('127.0.0.1', result, timeout=1.2)
    finally:
        server.close()
        await server.wait_closed()
    assert detected.service_name == 'ssh'
    assert detected.version == '9.6p1'
