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
