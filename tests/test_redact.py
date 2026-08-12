import unittest

from tomcat_diag.redact import redact_mapping, redact_text


class RedactionTests(unittest.TestCase):
    def test_redacts_jdbc_url_and_bearer_token(self):
        raw = (
            "url=jdbc:postgresql://alice:hunter2@db/app "
            "Authorization: Bearer abc.def"
        )

        cleaned = redact_text(raw)

        self.assertNotIn("hunter2", cleaned)
        self.assertNotIn("abc.def", cleaned)
        self.assertIn("[REDACTED]", cleaned)

    def test_redacts_sensitive_assignments_but_preserves_safe_heap_evidence(self):
        raw = 'password="secret123" api.token=token123 Xmx=2147483648'

        cleaned = redact_text(raw)

        self.assertNotIn("secret123", cleaned)
        self.assertNotIn("token123", cleaned)
        self.assertIn("Xmx=2147483648", cleaned)

    def test_redacts_nested_mapping_by_key(self):
        raw = {"connector": {"keystorePass": "changeit", "maxThreads": 200}}

        cleaned = redact_mapping(raw)

        self.assertEqual(cleaned["connector"]["keystorePass"], "[REDACTED]")
        self.assertEqual(cleaned["connector"]["maxThreads"], 200)


if __name__ == "__main__":
    unittest.main()
