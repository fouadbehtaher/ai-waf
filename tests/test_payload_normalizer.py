import unittest

from core.feature_engineering import (
    COMMAND_INJECTION_PATTERN,
    SQLI_PATTERN,
    TRAVERSAL_PATTERN,
    XSS_PATTERN,
)
from core.payload_normalizer import normalize_payload, with_decoded_view


class PayloadNormalizerTests(unittest.TestCase):
    def test_multi_layer_url_decoding(self) -> None:
        self.assertEqual(normalize_payload("..%252f..%252fetc%252fpasswd"), "../../etc/passwd")

    def test_html_entities_and_unicode_escapes(self) -> None:
        self.assertIn("<script", normalize_payload("&#60script&#62"))
        self.assertIn("alert", normalize_payload("\\u0061lert(1)"))

    def test_nul_bytes_and_comments_are_removed(self) -> None:
        self.assertEqual(normalize_payload("a%00b"), "ab")
        self.assertEqual(normalize_payload("select/**/1"), "select 1")

    def test_empty_input(self) -> None:
        self.assertEqual(normalize_payload(""), "")
        self.assertEqual(with_decoded_view(None), "")

    def test_encoded_attacks_are_matched_after_decoding(self) -> None:
        cases = [
            (TRAVERSAL_PATTERN, "q=..%2f..%2fetc%2fpasswd"),
            (XSS_PATTERN, "q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"),
            (SQLI_PATTERN, "q=%27%20OR%20%271%27%3D%271"),
            (COMMAND_INJECTION_PATTERN, "q=1%3Bid"),
        ]
        for pattern, raw in cases:
            with self.subTest(raw=raw):
                self.assertTrue(pattern.search(with_decoded_view(raw)))

    def test_ordinary_text_is_not_flagged(self) -> None:
        benign = [
            "how to select a seat on the plane",
            "union station parking and opening hours",
            "price < 50 and rating > 4",
            "O'Brien family restaurant",
            "update my shipping address to 12 Main Street",
            "tom & jerry, salt & pepper",
        ]
        for text in benign:
            with self.subTest(text=text):
                view = with_decoded_view(text)
                for pattern in (SQLI_PATTERN, XSS_PATTERN, TRAVERSAL_PATTERN, COMMAND_INJECTION_PATTERN):
                    self.assertIsNone(pattern.search(view))


if __name__ == "__main__":
    unittest.main()
