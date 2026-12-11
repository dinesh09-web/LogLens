import json
import re
from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from backend.detector.normalizer import InputNormalizer
from backend.config import Config

SIGNATURES_FILE = Path(__file__).resolve().parent / "signatures.json"


class ThreatDetector:
    """
    Regex-based threat detection engine with signature matching,
    input normalization, brute force correlation, and contextual severity classification.
    """

    def __init__(self, signatures_path=None, brute_force_threshold=None, brute_force_window=None):
        self.signatures_path = Path(signatures_path) if signatures_path else SIGNATURES_FILE
        self.brute_force_threshold = (
            brute_force_threshold if brute_force_threshold is not None else Config.BRUTE_FORCE_THRESHOLD
        )
        self.brute_force_window = (
            brute_force_window if brute_force_window is not None else Config.BRUTE_FORCE_WINDOW_SECONDS
        )
        self.signatures = []
        self._compiled_signatures = []
        self.load_signatures()

        # Rolling window tracker for failed auth per IP: ip -> deque of datetime timestamps
        self._auth_failures = defaultdict(deque)
        self._auth_check_counter = 0

    def load_signatures(self):
        """Loads and compiles regex signatures from signatures.json."""
        if not self.signatures_path.exists():
            raise FileNotFoundError(f"Signatures file not found at: {self.signatures_path}")

        with open(self.signatures_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        self.signatures = data.get("signatures", [])
        self._compiled_signatures = []
        for sig in self.signatures:
            try:
                compiled = re.compile(sig["pattern"])
                self._compiled_signatures.append({
                    "id": sig["id"],
                    "category": sig["category"],
                    "compiled": compiled,
                    "base_severity": sig.get("base_severity", "Medium"),
                    "description": sig.get("description", ""),
                    "confidence": sig.get("confidence", "Medium"),
                })
            except re.error as e:
                print(f"[Warning] Failed to compile signature {sig.get('id')}: {e}")

    def evaluate_severity(self, base_severity, status_code, response_size, category):
        """
        Calculates contextual severity based on server response and attack category.
        Distinguishes between blocked attempts vs potential exposure indicators.
        Does NOT treat an HTTP 200 response as confirmed compromise.
        """
        # An HTTP 200 response with data payload on an attack signature is an indicator
        # of potential exposure or execution that warrants verification. It does NOT prove compromise.
        is_potential_exposure = (status_code == 200 and response_size > 0 and category != "Brute Force")

        # Inherent signature severity is preserved:
        # High stays High; Critical stays Critical.
        # If blocked by server (400, 401, 403, 404), record as blocked attempt.
        if status_code in (400, 401, 403, 404):
            return base_severity, False

        if status_code >= 500:
            return base_severity, False

        return base_severity, is_potential_exposure

    def check_signatures(self, request_path, status_code, response_size):
        """
        Tests normalized variants of request_path against all compiled signatures.
        Returns detection metadata dict or None if no signature matches.
        """
        variants = InputNormalizer.normalize_variants(request_path)

        for sig in self._compiled_signatures:
            for variant in variants:
                match = sig["compiled"].search(variant)
                if match:
                    matched_snippet = match.group(0)[:60]
                    category = sig["category"]
                    base_sev = sig["base_severity"]
                    severity, is_pot_exposure = self.evaluate_severity(
                        base_sev, status_code, response_size, category
                    )

                    if is_pot_exposure:
                        server_note = (
                            "Server returned HTTP 200 with response data. "
                            "Potential exposure indicator — requires manual verification; does not prove compromise."
                        )
                    elif status_code in (400, 401, 403, 404):
                        server_note = f"Server returned HTTP {status_code} (Blocked or rejected attempt)."
                    elif status_code >= 500:
                        server_note = f"Server returned HTTP {status_code} (Application error / exception triggered)."
                    else:
                        server_note = f"Server returned HTTP {status_code}."

                    reason = f"{sig['description']} (Matched: '{matched_snippet}'). {server_note}"

                    return {
                        "attack_category": category,
                        "severity": severity,
                        "matched_signature": sig["id"],
                        "detection_reason": reason,
                        "is_potential_success": is_pot_exposure,
                    }

        return None

    def check_brute_force(self, ip_address, status_code, dt_object):
        """
        Correlates repeated 401 authentication failures from the same IP
        within a configurable sliding time window.
        Returns detection metadata dict if threshold exceeded, otherwise None.
        """
        if status_code != 401:
            return None

        if isinstance(dt_object, datetime):
            now = dt_object.replace(tzinfo=None) if dt_object.tzinfo is not None else dt_object
        else:
            now = datetime.now(timezone.utc).replace(tzinfo=None)

        window_start = now - timedelta(seconds=self.brute_force_window)

        q = self._auth_failures[ip_address]
        # Evict timestamps outside sliding window
        while q and q[0] < window_start:
            q.popleft()

        q.append(now)
        failure_count = len(q)

        # Periodically prune stale IP keys to bound memory on large logs (e.g. 500 MB)
        self._auth_check_counter += 1
        if self._auth_check_counter >= 5000:
            self._auth_check_counter = 0
            stale_ips = [
                k for k, dq in self._auth_failures.items()
                if not dq or dq[-1] < window_start
            ]
            for k in stale_ips:
                del self._auth_failures[k]

        if failure_count >= self.brute_force_threshold:
            severity = "Critical" if failure_count >= (self.brute_force_threshold * 4) else "High"
            reason = (
                f"Repeated authentication failure (HTTP 401) from {ip_address}: "
                f"{failure_count} failed requests in {self.brute_force_window}s window "
                f"(Threshold: {self.brute_force_threshold})."
            )
            return {
                "attack_category": "Brute Force",
                "severity": severity,
                "matched_signature": "BRUTE-401",
                "detection_reason": reason,
                "is_potential_success": False,
            }

        return None

    def analyze_event(self, parsed_line):
        """
        Complete analysis pipeline for a parsed log line dictionary.
        Returns a threat dictionary if suspicious, or None if clean.
        """
        ip = parsed_line.get("ip_address")
        path = parsed_line.get("request_path", "")
        status_code = parsed_line.get("status_code", 200)
        size = parsed_line.get("response_size", 0)
        dt = parsed_line.get("datetime")

        # 1. Check regex signatures on request path & query string
        sig_match = self.check_signatures(path, status_code, size)
        if sig_match:
            return sig_match

        # 2. Check brute force correlation on 401 status codes
        bf_match = self.check_brute_force(ip, status_code, dt)
        if bf_match:
            return bf_match

        return None
