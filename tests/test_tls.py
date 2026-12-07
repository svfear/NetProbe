import base64

from scanner.services.tls_inspector import _decode_peer_certificate

# A throwaway self-signed certificate (CN=test.local, SAN DNS:test.local),
# generated for this test only.
CERT_DER_B64 = (
    "MIIDUjCCAjqgAwIBAgIUasR4VXAmcCva3k6nyUOneux3vWEwDQYJKoZIhvcNAQELBQAwLTETMBEG"
    "A1UEAwwKdGVzdC5sb2NhbDEWMBQGA1UECgwNTmV0UHJvYmUgVGVzdDAeFw0yNjEyMDcwOTMzMzda"
    "Fw0yNzAxMDYwOTMzMzdaMC0xEzARBgNVBAMMCnRlc3QubG9jYWwxFjAUBgNVBAoMDU5ldFByb2Jl"
    "IFRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDFNwemlHvZbJukk8+s26yOfb/8"
    "eKinmbO78SOFMkkblZ5i28e1GGdpJWmzRMptDEsPHPQ1i8KKEyek1juQqvRB1cpGrOgMXDzL37TX"
    "H/r5y5SUs7R+VKpkSDBXzmVt9oehaSQ9OgzKIgXefMx2J6R8f2PsuUDjOf54A79rkcu1i6SeIk4H"
    "byPR7/ccqR8VJVbUm9F3hD0hIRdQ8mijDYY5W8nhlNjLNqzuIcIJhGXrCuwHxAro+S1174K4bnTo"
    "3bnBSjnm31SHuNF+8VMx7juzkkCEjsOfnUfIIa9T//9T/cPnxrnYYyHH8cChMHai4yCOPsYMWtjX"
    "3abRhFfD1pqBAgMBAAGjajBoMB0GA1UdDgQWBBT50VDSU+vVXryh71xk7bcjOL2FdTAfBgNVHSME"
    "GDAWgBT50VDSU+vVXryh71xk7bcjOL2FdTAPBgNVHRMBAf8EBTADAQH/MBUGA1UdEQQOMAyCCnRl"
    "c3QubG9jYWwwDQYJKoZIhvcNAQELBQADggEBAL5sTCWXk1krUHvb4yTGocdLMAEJK1h7qmdN1Scw"
    "HSuqahUn21m9YBcVA5AFwNmB323Vbt5iEmzQiHmeTw1GaeLLfVkhjVAMZY/g9qK2rwgvKIit2cDi"
    "0fciX8lu2GEffH3nY1vRA4Q2va55LlXW32nzf138m8iH87fIWYyG8Rjffp8Cnp70+P6qWkopHAPz"
    "PXw6J3wwebP4oISWgUhR33DspjCE73kC6EfTSCHBZB5cALI1c5Y7qGAlaan3ozEglCaPbvHpjjDa"
    "M66RFk8JZcfGSddt+u7SZay+QL8T0nu/lo/lW+Bly/44nEYHIACrqPleM06iRB4eLp4GJMChMBM="
)


class FakeSSLSocket:
    """Mimics the parts of an SSLSocket the inspector touches."""

    def __init__(self, der):
        self._der = der

    def getpeercert(self, binary_form=False):
        return self._der if binary_form else {}


def test_a_certificate_is_decoded_even_with_verification_off():
    """Regression: with verify_mode=CERT_NONE, getpeercert() returns {}, so
    --tls-info reported a placeholder instead of the subject, issuer and SANs
    the README promised."""
    decoded = _decode_peer_certificate(FakeSSLSocket(base64.b64decode(CERT_DER_B64)))
    assert decoded, 'certificate should decode'
    subject = dict(attribute for rdn in decoded['subject'] for attribute in rdn)
    assert subject.get('commonName') == 'test.local'
    assert ('DNS', 'test.local') in decoded['subjectAltName']


def test_no_certificate_means_no_dict():
    class Empty:
        def getpeercert(self, binary_form=False):
            return b'' if binary_form else {}
    assert _decode_peer_certificate(Empty()) == {}
