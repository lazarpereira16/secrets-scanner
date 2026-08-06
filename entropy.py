"""
entropy.py

Pattern matching (patterns.py) only catches secrets in KNOWN formats.
A random internal API key, a database password, a custom token format --
none of these match a known signature. Entropy analysis catches these by
looking for strings that are statistically "too random" to be normal
text, which is what secrets look like almost by definition (they're
generated to be unguessable).

Shannon entropy measures how unpredictable a string is, in bits per
character. English text is low entropy (~4 bits/char, lots of repeated
letters and patterns). Base64/hex secrets are high entropy (close to the
theoretical max for their character set) because every character is
essentially random.
"""

import math
import re
from collections import Counter

# Candidate strings to entropy-check: contiguous runs of base64-like or
# hex-like characters, long enough to plausibly be a secret rather than
# a normal identifier or word.
_CANDIDATE_REGEX = re.compile(r'[A-Za-z0-9+/=_-]{20,100}')

BASE64_CHARSET_SIZE = 64
HEX_CHARSET_SIZE = 16

# Thresholds tuned to flag genuinely random-looking strings while letting
# through normal code identifiers, UUIDs formatted with dashes, etc.
# These are conservative on purpose -- entropy detection is inherently
# noisier than pattern matching, so a higher bar here reduces false
# positives at some cost to recall (a fair tradeoff for a general-purpose
# secondary check that runs alongside 14 precise pattern rules).
BASE64_ENTROPY_THRESHOLD = 4.5
HEX_ENTROPY_THRESHOLD = 3.0


def shannon_entropy(s: str) -> float:
    """Returns entropy in bits per character. Higher = more random."""
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _looks_like_hex(s: str) -> bool:
    return bool(re.fullmatch(r'[0-9a-fA-F]+', s))


def find_high_entropy_strings(text: str, max_candidates: int = 500) -> list:
    """
    Scans text for substrings that are statistically likely to be secrets.
    Returns a list of (matched_string, entropy, position) tuples.

    SAFETY: max_candidates bounds how many matches are entropy-scored on
    a single file, so a pathological file full of long random-looking
    runs can't turn this into a slow scan (entropy calculation itself is
    cheap/linear, but this keeps total work bounded regardless).
    """
    results = []
    for i, match in enumerate(_CANDIDATE_REGEX.finditer(text)):
        if i >= max_candidates:
            break
        candidate = match.group(0)

        # Skip things that are almost certainly not secrets: repeated
        # single characters, common non-secret long strings.
        if len(set(candidate)) <= 3:
            continue

        if _looks_like_hex(candidate):
            entropy = shannon_entropy(candidate)
            if entropy >= HEX_ENTROPY_THRESHOLD and len(candidate) >= 32:
                results.append((candidate, entropy, match.start()))
                continue

        entropy = shannon_entropy(candidate)
        if entropy >= BASE64_ENTROPY_THRESHOLD:
            results.append((candidate, entropy, match.start()))

    return results
