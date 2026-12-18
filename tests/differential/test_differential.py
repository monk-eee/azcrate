"""Offline unit tests for Azcrate's live-ACR wire capture sanitizer."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sanitize import assert_sanitized, sanitize_value  # noqa: E402


class AcrSanitizeTests(unittest.TestCase):
    def test_sanitizes_acr_hosts_tokens_uuids_and_passwords(self) -> None:
        raw = {
            "www-authenticate": 'Bearer realm="https://myacr123.azurecr.io/oauth2/token",service="myacr123.azurecr.io"',
            "token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIzNA",
            "req_id": "d43c177c-b088-432a-85bc-091d9809954f",
            "note": "pw=super-secret-acr-pass",
        }
        clean = sanitize_value(raw, extra_secrets=("super-secret-acr-pass", "myacr123"))
        assert_sanitized(clean, extra_secrets=("super-secret-acr-pass", "myacr123"))
        self.assertIn("<registry>.azurecr.io", clean["www-authenticate"])
        self.assertEqual(clean["token"], "<jwt>")
        self.assertEqual(clean["req_id"], "<uuid>")
        self.assertEqual(clean["note"], "pw=<redacted>")

    def test_rejects_leaked_acr_host_or_jwt(self) -> None:
        with self.assertRaises(ValueError):
            assert_sanitized({"host": "realacr.azurecr.io"})
        with self.assertRaises(ValueError):
            assert_sanitized({"tok": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlMTIzNA"})


if __name__ == "__main__":
    unittest.main()
