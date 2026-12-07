from datetime import datetime, timezone

import pytest

import scanner.cli as cli
from scanner.models import ScanReport, ScanTechnique


class StubOrchestrator:
    """Records the keyword arguments the CLI builds."""

    captured = {}

    def __init__(self, **kwargs):
        StubOrchestrator.captured = kwargs

    async def scan(self, command_line=''):
        return ScanReport(targets=[], ports=[], technique=ScanTechnique.TCP_CONNECT, end_time=datetime.now(timezone.utc))


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(['--version'])
    assert excinfo.value.code == 0
    assert 'NetProbe' in capsys.readouterr().out


def test_the_disclaimer_flag_is_gone():
    """Regression: --acknowledge-disclaimer was parsed and never read, so it
    looked like a consent gate that did not exist."""
    with pytest.raises(SystemExit):
        cli.parse_args(['--acknowledge-disclaimer', '127.0.0.1'])


def test_scan_techniques_are_mutually_exclusive():
    with pytest.raises(SystemExit):
        cli.parse_args(['127.0.0.1', '-sT', '-sU'])


def test_tls_info_implies_service_detection(monkeypatch):
    """Regression: --tls-info on its own did nothing at all."""
    monkeypatch.setattr(cli, 'ScanOrchestrator', StubOrchestrator)
    cli.main(['127.0.0.1', '-p', '1', '--tls-info'])
    assert StubOrchestrator.captured['service_detection'] is True
    assert StubOrchestrator.captured['tls_inspection'] is True


def test_plain_scan_does_not_enable_detection(monkeypatch):
    monkeypatch.setattr(cli, 'ScanOrchestrator', StubOrchestrator)
    cli.main(['127.0.0.1', '-p', '1'])
    assert StubOrchestrator.captured['service_detection'] is False
    assert StubOrchestrator.captured['tls_inspection'] is False


def test_top_ports_out_of_range_is_a_clean_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        cli.main(['127.0.0.1', '--top-ports', '500'])
    assert excinfo.value.code == 1
    assert 'between 1 and 100' in capsys.readouterr().err


def test_a_huge_scan_is_noted_before_it_starts_and_still_runs(monkeypatch, capsys):
    """Regression: 65536 targets x 65535 ports used to be refused outright.

    A run that big is slow, not fatal, so the CLI says what it is about to do
    and starts. The stub orchestrator keeps the test from scanning a /16.
    """
    monkeypatch.setattr(cli, 'ScanOrchestrator', StubOrchestrator)
    cli.main(['10.0.0.0/16', '-p', '1-65535'])
    err = capsys.readouterr().err
    assert 'probes' in err
    assert 'long run, not an error' in err
    assert StubOrchestrator.captured['targets']


def test_a_bad_target_file_line_is_reported_not_skipped(tmp_path, capsys):
    targets = tmp_path / 'targets.txt'
    targets.write_text('127.0.0.1\n10.0.0.256\n')
    with pytest.raises(SystemExit) as excinfo:
        cli.main(['-iL', str(targets), '-p', '1'])
    assert excinfo.value.code == 1
    assert '10.0.0.256' in capsys.readouterr().err
