import io
import json
from datetime import datetime, timezone

import pytest

from scanner.models import HostResult, PortResult, PortStatus, ScanProtocol, ScanReport, ScanTechnique, TLSInfo
from scanner.output.csv_output import CSVFormatter
from scanner.output.html_output import HTMLFormatter
from scanner.output.json_output import JSONFormatter
from scanner.output.table import TableFormatter

# What a scanned host can put in a banner, a Server: header or a certificate.
HOSTILE_HTML = '<img src=x onerror=alert(1)>'
HOSTILE_MARKUP = 'evil[/bold]banner'
HOSTILE_ANSI = '\x1b]0;PWNED\x07banner'
HOSTILE_FORMULA = "=cmd|' /C calc'!A0"


def build_report(product=HOSTILE_HTML, version=HOSTILE_FORMULA, hostname='<script>alert("host")</script>', tls_subject='CN=<svg onload=alert(1)>'):
    report = ScanReport(targets=['<b>10.0.0.5</b>'], ports=[22], technique=ScanTechnique.TCP_CONNECT, command_line='netprobe <b>cli</b>')
    host = HostResult(ip='10.0.0.5', hostname=hostname)
    host.ports.append(PortResult(port=22, protocol=ScanProtocol.TCP, status=PortStatus.OPEN, service_name='ssh', product=product, version=version, confidence=95.0, rtt=0.01, reason='ok', tls_info=TLSInfo(subject=tls_subject, issuer='CA', sans=['DNS:<b>x</b>'], tls_version='TLSv1.3', cipher_suite='TLS_AES_256_GCM_SHA384')))
    report.hosts['10.0.0.5'] = host
    report.end_time = datetime.now(timezone.utc)
    return report


def render(formatter, report):
    buf = io.StringIO()
    formatter.format(report, buf)
    return buf.getvalue()


def test_html_never_emits_remote_markup():
    """Regression: a banner reached the report unescaped, so a hostile service
    could run script in the browser of whoever opened the report."""
    out = render(HTMLFormatter(), build_report())
    assert HOSTILE_HTML not in out
    assert '<img' not in out
    assert '<script>' not in out
    assert '<svg onload' not in out
    assert '&lt;svg onload=alert(1)&gt;' in out
    assert '<b>10.0.0.5' not in out
    assert '&lt;img src=x onerror=alert(1)&gt;' in out


def test_html_escapes_the_title_and_the_command_line():
    out = render(HTMLFormatter(), build_report())
    assert '<title>NetProbe Scan Report' in out
    assert '&lt;b&gt;10.0.0.5&lt;/b&gt;' in out
    assert 'netprobe &lt;b&gt;cli&lt;/b&gt;' in out


def test_html_does_not_request_anything_from_the_network():
    out = render(HTMLFormatter(), build_report())
    assert 'googleapis' not in out
    assert 'fonts.gstatic' not in out
    assert '<link' not in out


def test_csv_neutralises_spreadsheet_formulas():
    """Regression: a Server: header of =cmd|... was written as a live formula."""
    out = render(CSVFormatter(), build_report())
    row = [line for line in out.splitlines() if 'cmd' in line][0]
    assert "'=cmd" in row
    assert ',=cmd' not in row


def test_csv_keeps_ordinary_text_unchanged():
    out = render(CSVFormatter(), build_report(product='OpenSSH', version='9.6', hostname='box.example'))
    assert 'OpenSSH' in out and "'OpenSSH" not in out


def test_table_survives_markup_in_a_banner():
    """Regression: a banner containing [/bold] raised MarkupError, which the
    CLI reported as a critical error and which skipped every report file."""
    out = render(TableFormatter(), build_report(product=HOSTILE_MARKUP))
    assert '[/bold]' in out


def test_table_strips_terminal_escapes():
    """Regression: OSC and CSI sequences from a banner reached the terminal."""
    out = render(TableFormatter(), build_report(product=HOSTILE_ANSI))
    assert '\x1b' not in out
    assert 'PWNED' in out


def test_all_four_formats_render_a_hostile_report():
    report = build_report()
    for formatter in (TableFormatter(), HTMLFormatter(), JSONFormatter(), CSVFormatter()):
        assert render(formatter, report)


def test_json_ports_are_sorted_by_number():
    report = build_report()
    host = report.hosts['10.0.0.5']
    host.ports = [
        PortResult(port=443, protocol=ScanProtocol.TCP, status=PortStatus.OPEN),
        PortResult(port=22, protocol=ScanProtocol.TCP, status=PortStatus.OPEN),
        PortResult(port=80, protocol=ScanProtocol.TCP, status=PortStatus.OPEN),
    ]
    data = json.loads(render(JSONFormatter(), report))
    assert [p['port'] for p in data['hosts']['10.0.0.5']['ports']] == [22, 80, 443]
