import urllib.parse
import re

class InputNormalizer:
    """Normalizes URL paths, parameters, and payloads to defeat evasion techniques."""

    @staticmethod
    def recursive_url_decode(value, max_depth=3):
        """
        Recursively URL-decodes a string up to max_depth passes
        to counter single, double, or multi-stage URL encoding attacks.
        """
        if not value or not isinstance(value, str):
            return ""

        current = value
        for _ in range(max_depth):
            # Replace '+' with space in query parameters
            with_spaces = current.replace("+", " ")
            decoded = urllib.parse.unquote(with_spaces)
            if decoded == current:
                break
            current = decoded
        return current

    @classmethod
    def normalize_variants(cls, raw_path):
        """
        Generates normalized representations of an input path/query.
        Returns a list of variants to test against signatures:
        1. Original raw path
        2. Fully recursive URL-decoded representation
        3. Null-byte sanitized and whitespace-collapsed representation
        """
        if not raw_path:
            return [""]

        variants = [raw_path]
        decoded = cls.recursive_url_decode(raw_path)
        if decoded != raw_path:
            variants.append(decoded)

        # Sanitize null bytes (%00, \x00) and collapse whitespace
        sanitized = decoded.replace("\x00", "").replace("%00", "")
        collapsed = re.sub(r"\s+", " ", sanitized)
        if collapsed not in variants:
            variants.append(collapsed)

        return variants
