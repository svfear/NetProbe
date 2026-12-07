import asyncio
import logging
import os
import ssl
import tempfile
from typing import Optional
from ..models import TLSInfo
from ..utils.text import clean_remote_text
logger = logging.getLogger(__name__)

def _decode_peer_certificate(ssl_object) -> dict:
    """Return the peer certificate as a dict.

    With verification disabled, getpeercert() returns an empty dict, so the
    DER form has to be decoded separately. _test_decode_cert is CPython's own
    decoder and the only way to read a certificate without adding a
    dependency; when it is unavailable the caller falls back to a placeholder.
    """
    der = ssl_object.getpeercert(binary_form=True)
    if not der:
        return {}
    decoder = getattr(ssl._ssl, '_test_decode_cert', None)
    if decoder is None:
        return {}
    fd, path = tempfile.mkstemp(suffix='.pem')
    try:
        with os.fdopen(fd, 'w') as handle:
            handle.write(ssl.DER_cert_to_PEM_cert(der))
        return decoder(path)
    except Exception as e:
        logger.debug(f'Could not decode peer certificate: {e}')
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


async def inspect_tls(host: str, port: int, timeout: float=5.0) -> Optional[TLSInfo]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        conn = asyncio.open_connection(host, port, ssl=ctx)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        transport = writer.transport
        ssl_object = transport.get_extra_info('ssl_object')
        tls_info = TLSInfo(subject='', issuer='')
        if ssl_object:
            cert = ssl_object.getpeercert(binary_form=False) or _decode_peer_certificate(ssl_object)
            if cert:
                tls_info.subject = clean_remote_text(_format_dn(cert.get('subject', ())), 300)
                tls_info.issuer = clean_remote_text(_format_dn(cert.get('issuer', ())), 300)
                tls_info.sans = _extract_sans(cert)
            else:
                der_cert = ssl_object.getpeercert(binary_form=True)
                if der_cert:
                    tls_info.subject = '(certificate present, details unavailable without verification)'
            tls_info.tls_version = clean_remote_text(ssl_object.version()) or ''
            cipher_info = ssl_object.cipher()
            if cipher_info:
                tls_info.cipher_suite = clean_remote_text(cipher_info[0]) or ''
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return tls_info
    except asyncio.TimeoutError:
        logger.debug(f'TLS inspection timed out for {host}:{port}')
        return None
    except ssl.SSLError as e:
        logger.debug(f'TLS error for {host}:{port}: {e}')
        return None
    except ConnectionRefusedError:
        logger.debug(f'Connection refused for TLS inspection at {host}:{port}')
        return None
    except OSError as e:
        logger.debug(f'OS error during TLS inspection for {host}:{port}: {e}')
        return None
    except Exception as e:
        logger.debug(f'Unexpected error during TLS inspection for {host}:{port}: {e}')
        return None

def _format_dn(dn_tuple: tuple) -> str:
    parts = []
    dn_map = {'commonName': 'CN', 'organizationName': 'O', 'organizationalUnitName': 'OU', 'countryName': 'C', 'stateOrProvinceName': 'ST', 'localityName': 'L'}
    for rdn in dn_tuple:
        for attr_type, attr_value in rdn:
            short = dn_map.get(attr_type, attr_type)
            parts.append(f'{short}={attr_value}')
    return ', '.join(parts)

def _extract_sans(cert: dict) -> list:
    sans = []
    for san_type, san_value in list(cert.get('subjectAltName', ()))[:20]:
        sans.append(clean_remote_text(f'{san_type}:{san_value}', 120) or '')
    return sans
