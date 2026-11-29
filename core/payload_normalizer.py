"""Canonicalise request text before signature matching.

Attackers hide payloads behind URL encoding (often several layers), HTML
entities, unicode escapes, NUL bytes and SQL comments. The rule patterns in
feature_engineering.py only see what this function returns, so a payload such
as ``..%252f..%252fetc%252fpasswd`` is matched in its decoded form.
"""
import html
import re
from urllib.parse import unquote_plus

_MAX_DECODE_ROUNDS = 4
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]{2})")
_SQL_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_BAD_ENTITY = re.compile(r"&#(x[0-9a-fA-F]+|\d+)(?![0-9a-fA-F;])")
_WHITESPACE = re.compile(r"\s+")


def _decode_once(text: str) -> str:
    text = _BAD_ENTITY.sub(lambda m: "&#{};".format(m.group(1)), text)
    text = html.unescape(text)
    text = _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
    text = _HEX_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
    return unquote_plus(text)


def normalize_payload(text: str) -> str:
    """Return a lower-cased, decoded, whitespace-collapsed view of ``text``."""
    if not text:
        return ""
    current = text
    for _ in range(_MAX_DECODE_ROUNDS):
        decoded = _decode_once(current)
        if decoded == current:
            break
        current = decoded
    current = current.replace("\x00", "")
    current = _SQL_BLOCK_COMMENT.sub(" ", current)
    return _WHITESPACE.sub(" ", current).lower()


def with_decoded_view(text: str) -> str:
    """Raw text plus its decoded form, so existing raw-text patterns still match."""
    normalized = normalize_payload(text)
    raw = (text or "").lower()
    return raw if normalized == raw else raw + " " + normalized
