import ssl
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from lcsa.http_assessment import _decode_certificate_metadata, inspect_tls_certificate


class TlsInspectionTests(unittest.TestCase):
    @patch("lcsa.http_assessment.subprocess.run")
    def test_decodes_certificate_expiry_and_identity(self, mocked_run):
        expiry = (datetime.now(timezone.utc) + timedelta(days=30)).strftime(
            "%b %d %H:%M:%S %Y GMT"
        )
        mocked_run.return_value = subprocess.CompletedProcess(
            args=["openssl"],
            returncode=0,
            stdout=f"subject=CN=example.test\nissuer=CN=Example CA\nnotAfter={expiry}\n".encode(),
            stderr=b"",
        )

        result = _decode_certificate_metadata(b"der-certificate")

        self.assertEqual(result["subject"], "CN=example.test")
        self.assertEqual(result["issuer"], "CN=Example CA")
        self.assertGreaterEqual(result["expires_in_days"], 15)
        mocked_run.assert_called_once()

    @patch("lcsa.http_assessment.ssl.create_default_context")
    @patch("lcsa.http_assessment.socket.create_connection")
    @patch("lcsa.http_assessment._decode_certificate_metadata")
    def test_performs_one_handshake_without_trust_validation(
        self, decode_mock, connection_mock, context_mock
    ):
        raw_socket = MagicMock()
        raw_context = MagicMock()
        raw_context.__enter__.return_value = raw_socket
        tls_socket = MagicMock()
        tls_socket.getpeercert.return_value = b"certificate-der"
        tls_socket.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        tls_socket.version.return_value = "TLSv1.3"
        tls_context = MagicMock()
        tls_context.__enter__.return_value = tls_socket
        context = MagicMock()
        context.wrap_socket.return_value = tls_context
        context_mock.return_value = context
        connection_mock.return_value = raw_context
        decode_mock.return_value = {"subject": "CN=example.test"}

        result = inspect_tls_certificate("127.0.0.1", 443)

        self.assertEqual(result["tls_version"], "TLSv1.3")
        self.assertEqual(result["subject"], "CN=example.test")
        self.assertEqual(result["trust_validation"], "not_performed")
        self.assertEqual(context.verify_mode, ssl.CERT_NONE)
        connection_mock.assert_called_once_with(("127.0.0.1", 443), timeout=5.0)
        context.wrap_socket.assert_called_once_with(raw_socket, server_hostname="127.0.0.1")
        tls_socket.getpeercert.assert_called_once_with(binary_form=True)

    @patch("lcsa.http_assessment.subprocess.run", side_effect=FileNotFoundError("openssl"))
    def test_surfaces_missing_openssl_without_losing_handshake_data(self, _mocked_run):
        result = _decode_certificate_metadata(b"der-certificate")
        self.assertEqual(result["certificate_metadata_error"], "FileNotFoundError")


if __name__ == "__main__":
    unittest.main()
