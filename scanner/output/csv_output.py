import csv
from typing import IO
from ..models import ScanReport
from ..utils.text import csv_cell


class CSVFormatter:

    def format(self, report: ScanReport, file: IO) -> None:
        writer = csv.writer(file)
        writer.writerow(['IP', 'Hostname', 'Port', 'Protocol', 'Status', 'Service', 'Product', 'Version', 'Confidence', 'RTT', 'Reason', 'TLS Version', 'Cipher Suite', 'TLS Subject'])
        for ip, host in report.hosts.items():
            hostname = csv_cell(host.hostname)
            for p in sorted(host.ports, key=lambda x: x.port):
                tls_version = ''
                tls_cipher = ''
                tls_subject = ''
                if p.tls_info:
                    tls_version = csv_cell(p.tls_info.tls_version)
                    tls_cipher = csv_cell(p.tls_info.cipher_suite)
                    tls_subject = csv_cell(p.tls_info.subject)
                writer.writerow([csv_cell(ip), hostname, p.port, p.protocol.value, p.status.value, csv_cell(p.service_name), csv_cell(p.product), csv_cell(p.version), f'{p.confidence:.0f}%' if p.confidence > 0 else '', f'{p.rtt:.4f}' if p.rtt is not None else '', csv_cell(p.reason), tls_version, tls_cipher, tls_subject])
