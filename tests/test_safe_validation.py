import socket
import threading
import unittest
from unittest.mock import patch

from lcsa.safe_validation import check_ssh_auth_methods, summarize


class SafeValidationTests(unittest.TestCase):
    def test_reads_ssh_banner_without_sending_client_data(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        port = listener.getsockname()[1]
        received_data = []

        def serve():
            try:
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(2)
                    connection.sendall(b"SSH-2.0-test-server\r\n")
                    received_data.append(connection.recv(1))
            finally:
                listener.close()

        server = threading.Thread(target=serve)
        server.start()
        result = summarize("127.0.0.1", port, "ssh-banner")
        server.join(timeout=3)

        self.assertFalse(server.is_alive())
        self.assertEqual(result["probe"], "ssh-banner")
        self.assertEqual(result["banner"], "SSH-2.0-test-server")
        self.assertEqual(received_data, [b""])
        self.assertIn("no se negoció autenticación", result["note"])

    def test_rejects_unsupported_checks(self):
        with self.assertRaises(ValueError):
            summarize("127.0.0.1", 22, "ssh-auth-methods")

    @patch("lcsa.safe_validation.socket.create_connection", side_effect=OSError("connection refused"))
    def test_reports_connection_errors_without_raising(self, _mock_connection):
        result = check_ssh_auth_methods("127.0.0.1", 22, timeout=0.1)
        self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()
