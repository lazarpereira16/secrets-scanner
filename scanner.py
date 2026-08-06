"""
scanner.py

Combines pattern.py (known secret formats) and entropy.py (unknown
high-entropy strings) into one scan function, plus the logic for
deciding what to actually report.

KEY DESIGN DECISION -- contextual entropy filtering: a raw high-entropy
check alone flags things like git commit hashes and checksums constantly
(a 40-char hex commit hash has entropy nearly indistinguishable from a
real secret). To keep the false-positive rate usable, entropy-based
findings are only reported when the line ALSO contains a keyword like
"key", "secret", "token", or "password" nearby. Pattern-based findings
(patterns.py) don't need this -- they're already specific enough on
their own.
"""

import re

from patterns import PATTERNS
from entropy import find_high_entropy_strings

CONTEXT_KEYWORDS = [
    "key", "secret", "token", "password", "passwd", "credential",
    "auth", "apikey", "private", "pwd", "pass",
]
_CONTEXT_RE = re.compile("|".join(CONTEXT_KEYWORDS), re.IGNORECASE)

MAX_FILE_BYTES = 2_000_000  # don't scan absurdly large files -- DoS guard, matches phishing project's approach


def mask_secret(value: str, reveal: bool = False) -> str:
    """Shows just enough of a secret to identify/revoke it, without
    putting the full value in a report, terminal scrollback, or log
    file. Default behavior; --reveal overrides this explicitly."""
    if reveal:
        return value
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"


def scan_text(content: str, source_label: str = "") -> list:
    """
    Scans a block of text (a file's content, or a diff hunk's added
    lines) for secrets. Returns a list of finding dicts:
    {
        "rule": str, "severity": str, "matched_value": str,
        "line_number": int, "line_preview": str, "source": str,
    }
    """
    if len(content) > MAX_FILE_BYTES:
        content = content[:MAX_FILE_BYTES]

    findings = []
    lines = content.splitlines()

    for line_num, line in enumerate(lines, start=1):
        # Pattern-based matches
        for rule_name, regex, severity in PATTERNS:
            for match in regex.finditer(line):
                value = match.group(0)
                findings.append({
                    "rule": rule_name,
                    "severity": severity,
                    "matched_value": value,
                    "line_number": line_num,
                    "line_preview": _preview_line(line, match.start(), match.end()),
                    "source": source_label,
                    "detection_method": "pattern",
                })

        # Entropy-based matches, only when the line has contextual support
        if _CONTEXT_RE.search(line):
            for value, entropy_score, pos in find_high_entropy_strings(line):
                # Skip if this exact span was already caught by a pattern rule
                if any(value in f["matched_value"] or f["matched_value"] in value for f in findings
                       if f["line_number"] == line_num):
                    continue
                findings.append({
                    "rule": "high_entropy_string",
                    "severity": "medium",
                    "matched_value": value,
                    "line_number": line_num,
                    "line_preview": _preview_line(line, pos, pos + len(value)),
                    "source": source_label,
                    "detection_method": f"entropy ({entropy_score:.1f} bits/char)",
                })

    return findings


def _preview_line(line: str, start: int, end: int, context_chars: int = 20) -> str:
    """Builds a short preview of the line with the matched secret masked,
    for safe display in reports without needing --reveal."""
    secret = line[start:end]
    masked = mask_secret(secret)
    pre_start = max(0, start - context_chars)
    post_end = min(len(line), end + context_chars)
    prefix = ("..." if pre_start > 0 else "") + line[pre_start:start]
    suffix = line[end:post_end] + ("..." if post_end < len(line) else "")
    return f"{prefix}{masked}{suffix}"
