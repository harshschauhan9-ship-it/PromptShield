"""Text normalization and bounded obfuscation inspection.

Safeguards:
- Strips zero-width/invisible Unicode characters and normalizes whitespace.
- Inspects Base64-like tokens within strict size and count bounds.
- Never executes, renders, or evaluates any decoded payload.
"""

import base64
from dataclasses import dataclass, field
import re
import unicodedata

# Invisible/zero-width characters often used to evade naive keyword filters
_ZERO_WIDTH_CHARS = {
    "\u200b",  # Zero width space
    "\u200c",  # Zero width non-joiner
    "\u200d",  # Zero width joiner
    "\u2060",  # Word joiner
    "\ufeff",  # Zero width no-break space / BOM
    "\u00ad",  # Soft hyphen
}
_ZERO_WIDTH_RE = re.compile("[" + "".join(_ZERO_WIDTH_CHARS) + "]")

# Strict bounds for Base64 decoding safeguard
MAX_BASE64_CANDIDATES = 5
MIN_BASE64_LEN = 16
MAX_BASE64_LEN = 2048
MAX_DECODED_BYTES = 1536
MIN_PRINTABLE_RATIO = 0.85

_BASE64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{16,2048}(?![A-Za-z0-9+/=_-])"
)


@dataclass
class NormalizedText:
    """Result of normalizing input text for downstream detectors."""

    original_text: str
    normalized_text: str
    zero_width_count: int = 0
    decoded_payloads: list[str] = field(default_factory=list)
    decoded_payload_spans: list[tuple[str, int, int]] = field(default_factory=list)
    base64_candidates_checked: int = 0


def _is_mostly_printable(text: str) -> bool:
    """Return True if decoded text is mostly readable UTF-8 characters."""
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= MIN_PRINTABLE_RATIO


def _safe_decode_base64_token(token: str) -> str | None:
    """Decode a single bounded Base64 candidate into inert text, or return None."""
    if not (MIN_BASE64_LEN <= len(token) <= MAX_BASE64_LEN):
        return None
    # Skip tokens that look like standard hex hashes or plain words without padding/mix
    if len(token) % 4 != 0:
        return None

    try:
        if "-" in token or "_" in token:
            raw_bytes = base64.urlsafe_b64decode(token.encode("ascii"))
        else:
            raw_bytes = base64.b64decode(token.encode("ascii"), validate=True)
    except Exception:
        return None

    if not raw_bytes or len(raw_bytes) > MAX_DECODED_BYTES:
        return None

    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None

    if not _is_mostly_printable(decoded):
        return None

    # Require at least one space or punctuation so random tokens aren't treated as prose payloads
    if not any(ch in decoded for ch in (" ", ":", "=", "\n", ".")):
        return None

    return decoded


def normalize_text(text: str) -> NormalizedText:
    """Normalize text and safely inspect bounded Base64 segments as inert strings."""
    if not text:
        return NormalizedText(original_text="", normalized_text="")

    # 1. Count and remove zero-width obfuscation characters
    zero_width_matches = _ZERO_WIDTH_RE.findall(text)
    cleaned = _ZERO_WIDTH_RE.sub("", text)

    # 2. NFKC normalization collapses fullwidth/homoglyph compatibility characters
    cleaned = unicodedata.normalize("NFKC", cleaned)

    # 3. Collapse excessive whitespace while preserving newlines for structural checks
    cleaned = re.sub(r"[ \t\f\v]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()

    # 4. Bounded Base64 inspection (never executed; only checked for readable text)
    decoded_payloads: list[str] = []
    decoded_payload_spans: list[tuple[str, int, int]] = []
    candidate_matches = list(_BASE64_TOKEN_RE.finditer(cleaned))[:MAX_BASE64_CANDIDATES]
    for match in candidate_matches:
        token = match.group(0)
        decoded = _safe_decode_base64_token(token)
        if decoded:
            decoded_payloads.append(decoded)
            decoded_payload_spans.append((decoded, match.start(), match.end()))

    return NormalizedText(
        original_text=text,
        normalized_text=cleaned,
        zero_width_count=len(zero_width_matches),
        decoded_payloads=decoded_payloads,
        decoded_payload_spans=decoded_payload_spans,
        base64_candidates_checked=len(candidate_matches),
    )
