import unittest

from types import SimpleNamespace

from lcsa.attack.modules.web.baseline import run


class FakeHTTP:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def request(self, method, path, *, headers=None, body=None):
        self.calls.append((method, path, headers, body))
        return self.response


class HTTPBaselineTests(unittest.TestCase):
    def context(self, response):
        http = FakeHTTP(response)
        ctx = SimpleNamespace(http=http)
        return ctx, http

    def test_sends_exactly_one_read_only_get_to_root(self):
        response = SimpleNamespace(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body_sample=b"<title>OWASP Juice Shop</title>",
            body_truncated=False,
        )
        context, http = self.context(response)

        outcome = run(context)

        self.assertEqual(len(http.calls), 1)
        self.assertEqual(http.calls[0][0:2], ("GET", "/"))
        self.assertIsNone(http.calls[0][3])
        self.assertTrue(outcome.verified)
        self.assertEqual(outcome.requests_made, 1)

    def test_verifies_juice_shop_marker_case_insensitively(self):
        response = SimpleNamespace(
            status_code=200,
            headers=(),
            body_sample=b"<title>OWASP JUICE SHOP</title>",
            body_truncated=False,
        )
        context, _ = self.context(response)

        self.assertTrue(run(context).verified)

    def test_does_not_verify_other_http_200_application(self):
        response = SimpleNamespace(
            status_code=200,
            headers=(),
            body_sample=b"<title>Other application</title>",
            body_truncated=False,
        )
        context, _ = self.context(response)

        outcome = run(context)

        self.assertFalse(outcome.verified)
        self.assertIn("no se encontró la marca", outcome.summary)

    def test_does_not_verify_non_200_response(self):
        response = SimpleNamespace(
            status_code=503,
            headers=(),
            body_sample=b"OWASP Juice Shop",
            body_truncated=False,
        )
        context, _ = self.context(response)

        outcome = run(context)

        self.assertFalse(outcome.verified)
        self.assertIn("HTTP 503", outcome.summary)

    def test_evidence_never_contains_response_body(self):
        secret_body = b"OWASP Juice Shop with sample-only content"
        response = SimpleNamespace(
            status_code=200,
            headers=(("Content-Type", "text/html"),),
            body_sample=secret_body,
            body_truncated=False,
        )
        context, _ = self.context(response)

        outcome = run(context)
        evidence_text = repr(outcome.evidence)

        self.assertNotIn(secret_body.decode(), evidence_text)
        self.assertFalse(outcome.evidence[0]["response_body_stored"])


if __name__ == "__main__":
    unittest.main()
