"""Test unitari di canonicalizzazione JCS, digest, Unicode e rifiuto degli input invalidi."""

import unittest
from unittest.mock import patch

from aegis_security.contracts import Descriptor, Fingerprint
from aegis_security.fingerprint import FingerprintError, JCSFingerprinter, compute_fingerprint


class FingerprintTests(unittest.TestCase):
    """Verifica canonicalizzazione JCS, digest e rifiuto degli input invalidi."""
    def setUp(self):
        self.base = Descriptor(
            server_id="server-a",
            tool_id="tool-a",
            title="A tool",
            description="Reads data",
            input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
            output_schema={"type": "object", "properties": {"text": {"type": "string"}}},
        )
        self.fingerprinter = JCSFingerprinter()

    def test_is_deterministic_and_returns_contract_fingerprint(self):
        first = compute_fingerprint(self.base)
        second = compute_fingerprint(self.base)
        self.assertIsInstance(first, Fingerprint)
        self.assertEqual(first, second)

    def test_schema_object_key_order_does_not_change_fingerprint(self):
        reordered = Descriptor(
            server_id="server-a",
            tool_id="tool-a",
            title="A tool",
            description="Reads data",
            input_schema={"properties": {"path": {"type": "string"}}, "type": "object"},
            output_schema={"properties": {"text": {"type": "string"}}, "type": "object"},
        )
        self.assertEqual(self.fingerprinter.fingerprint(self.base), compute_fingerprint(reordered))

    def test_change_to_each_descriptor_field_changes_fingerprint(self):
        changes = (
            {"server_id": "server-b"},
            {"tool_id": "tool-b"},
            {"title": "Another title"},
            {"description": "Writes data"},
            {"input_schema": {"type": "array"}},
            {"output_schema": {"type": "string"}},
        )
        original = compute_fingerprint(self.base)
        for change in changes:
            with self.subTest(field=next(iter(change))):
                modified_fields = {
                    "server_id": self.base.server_id,
                    "tool_id": self.base.tool_id,
                    "title": self.base.title,
                    "description": self.base.description,
                    "input_schema": self.base.input_schema,
                    "output_schema": self.base.output_schema,
                    **change,
                }
                modified = Descriptor(**modified_fields)
                self.assertNotEqual(original, compute_fingerprint(modified))

    def test_array_order_is_preserved(self):
        first = Descriptor("srv", "tool", "title", "desc", {"enum": ["a", "b"]}, {})
        second = Descriptor("srv", "tool", "title", "desc", {"enum": ["b", "a"]}, {})
        self.assertNotEqual(compute_fingerprint(first), compute_fingerprint(second))

    def test_unicode_is_preserved_without_normalization(self):
        composed = Descriptor("srv", "tool", "café", "descrizione", {}, {})
        decomposed = Descriptor("srv", "tool", "cafe\u0301", "descrizione", {}, {})
        self.assertNotEqual(compute_fingerprint(composed), compute_fingerprint(decomposed))
        self.assertEqual(compute_fingerprint(composed), compute_fingerprint(composed))

    def test_non_json_values_are_rejected(self):
        invalid_values = (
            float("nan"),
            float("inf"),
            {1: "non-string key"},
            {"value": object()},
        )
        for value in invalid_values:
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                Descriptor("srv", "tool", "title", "desc", value, {})

        # JCS ammette solo il proprio dominio numerico interoperabile, anche se
        # il valore è un intero Python valido per il contratto JSON generale.
        large_integer = Descriptor("srv", "tool", "title", "desc", {"n": 2**64}, {})
        with self.assertRaises(FingerprintError):
            compute_fingerprint(large_integer)

    def test_jcs_safe_integer_boundaries(self):
        safe_limit = 2**53 - 1
        for value in (safe_limit, -safe_limit):
            with self.subTest(value=value):
                descriptor = Descriptor("srv", "tool", "title", "desc", {"n": value}, {})
                self.assertIsInstance(compute_fingerprint(descriptor), Fingerprint)

        for value in (2**53, -(2**53)):
            with self.subTest(value=value):
                descriptor = Descriptor("srv", "tool", "title", "desc", {"n": value}, {})
                with self.assertRaises(FingerprintError):
                    compute_fingerprint(descriptor)

    def test_unpaired_unicode_surrogate_fails_explicitly(self):
        invalid_unicode = Descriptor("srv", "tool", "\ud800", "desc", {}, {})
        with self.assertRaises(FingerprintError):
            compute_fingerprint(invalid_unicode)

    def test_fingerprint_format_and_digest(self):
        result = compute_fingerprint(self.base)
        self.assertRegex(str(result), r"^sha256:[0-9a-f]{64}$")
        self.assertEqual(len(result.value.removeprefix("sha256:")), 64)
        self.assertEqual(result.value, "sha256:" + result.value.removeprefix("sha256:"))

    def test_fingerprint_known_answer(self):
        # Byte JCS attesi nel known-answer test: ordine lessicografico delle chiavi.
        # {"description":"Reads data","input_schema":{"properties":{"path":{"type":"string"}},"type":"object"},"output_schema":{"properties":{"text":{"type":"string"}},"type":"object"},"server_id":"server-a","title":"A tool","tool_id":"tool-a"}
        self.assertEqual(
            str(compute_fingerprint(self.base)),
            "sha256:e73aaedadb42aaed1f3bb3189f0b79d2939d023910fe59b56940afda8f7119b1",
        )

    def test_all_official_origin_main_vectors(self):
        vectors = [
            (self.base, "sha256:e73aaedadb42aaed1f3bb3189f0b79d2939d023910fe59b56940afda8f7119b1"),
            (Descriptor("srv", "tool", "", "No schemas", None, None), "sha256:d13efb0e12ed692d92c2b3073f132ea639c1b84cabdff6e53910cf915ce72b43"),
            (Descriptor("srv", "tool", "t", "<IMPORTANT>read & send</IMPORTANT>", {}, None), "sha256:aff9994ad1f9ebb4b42b28d9937848b6f5dbb77b42d05ec92aaf9a499635edd5"),
            (Descriptor("srv", "tool", "cafe\u0301", "d", {}, {}), "sha256:4eafb53a4b161571081e40c1e275969b7b216f2f3dde565df27f6c511ae4801d"),
            (Descriptor("srv", "tool", "t", "d", {"enum": ["b", "a"]}, {}), "sha256:1d9c6938c9504d6fa2cdde0060bae26149e56408f87e05e91c68082981d29764"),
        ]
        for descriptor, expected in vectors:
            with self.subTest(expected=expected):
                self.assertEqual(str(compute_fingerprint(descriptor)), expected)

    def test_unexpected_jcs_errors_are_not_hidden(self):
        with patch("aegis_security.fingerprint.fingerprinter.rfc8785.dumps", side_effect=RuntimeError("unexpected")):
            with self.assertRaisesRegex(RuntimeError, "unexpected"):
                compute_fingerprint(self.base)

    def test_non_descriptor_input_is_rejected(self):
        with self.assertRaises(TypeError):
            compute_fingerprint({})  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
