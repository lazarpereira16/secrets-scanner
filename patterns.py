"""
patterns.py

Regex signatures for common secret formats. Each pattern is deliberately
specific (matches a real service's known token format) rather than
generic, which keeps the false-positive rate low. Generic/unknown
secrets are caught separately by entropy.py.

SAFETY NOTE ON REGEX DESIGN: every pattern here uses bounded quantifiers
(fixed or capped repeat counts, e.g. {16,64} not {16,}) and no nested
quantifiers. This is deliberate -- unbounded or nested quantifiers on
attacker-influenced input (a malicious file designed to be scanned) can
cause catastrophic backtracking (ReDoS). See test_secrets_scanner.py for
a test that scans a pathological input and asserts it completes quickly.
"""

import re

# (rule_name, compiled_regex, severity) -- severity is just for display/sorting
PATTERNS = [
    ("aws_access_key_id",
     re.compile(r'\b(AKIA|ASIA)[0-9A-Z]{16}\b'),
     "critical"),

    ("aws_secret_access_key",
     re.compile(r'(?i)aws_?(secret|private)_?(access_)?key\s*[=:]\s*[\'"]?([A-Za-z0-9/+]{40})[\'"]?'),
     "critical"),

    ("github_token",
     re.compile(r'\bgh[pousr]_[A-Za-z0-9]{36,255}\b'),
     "critical"),

    ("gitlab_token",
     re.compile(r'\bglpat-[A-Za-z0-9_-]{20,64}\b'),
     "critical"),

    ("slack_token",
     re.compile(r'\bxox[baprs]-[0-9A-Za-z-]{10,72}\b'),
     "critical"),

    ("slack_webhook",
     re.compile(r'https://hooks\.slack\.com/services/T[0-9A-Za-z]{6,12}/B[0-9A-Za-z]{6,12}/[0-9A-Za-z]{16,32}'),
     "high"),

    ("stripe_key",
     re.compile(r'\b(sk|rk)_(live|test)_[0-9A-Za-z]{16,64}\b'),
     "critical"),

    ("google_api_key",
     re.compile(r'\bAIza[0-9A-Za-z_-]{35}\b'),
     "high"),

    ("twilio_key",
     re.compile(r'\bSK[0-9a-fA-F]{32}\b'),
     "high"),

    ("private_key_block",
     re.compile(r'-----BEGIN (RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----'),
     "critical"),

    ("jwt",
     re.compile(r'\beyJ[A-Za-z0-9_-]{10,500}\.eyJ[A-Za-z0-9_-]{10,500}\.[A-Za-z0-9_-]{10,500}\b'),
     "medium"),

    ("basic_auth_url",
     re.compile(r'[a-zA-Z][a-zA-Z0-9+.-]{2,15}://[^/\s:@"\']{3,40}:[^/\s:@"\']{3,60}@[^/\s"\']{3,80}'),
     "high"),

    ("generic_api_key_assignment",
     re.compile(
         r'(?i)\b(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)'
         r'\s*[=:]\s*[\'"]([A-Za-z0-9_\-/+=]{16,128})[\'"]'
     ),
     "medium"),

    ("generic_password_assignment",
     re.compile(r'(?i)\bpassword\s*[=:]\s*[\'"]([^\'"\s]{6,128})[\'"]'),
     "low"),
]

# Files/paths never worth scanning -- binary formats, lockfiles that are
# full of legitimate long hashes (which would otherwise trip the entropy
# detector constantly), and vendored dependencies.
SKIP_PATH_PATTERNS = [
    r'\.git/', r'node_modules/', r'\.venv/', r'venv/', r'__pycache__/',
    r'\.(png|jpg|jpeg|gif|ico|pdf|zip|tar|gz|woff2?|ttf|eot|mp4|mp3|exe|dll|so|bin)$',
    r'package-lock\.json$', r'yarn\.lock$', r'poetry\.lock$', r'Cargo\.lock$',
    r'\.secrets_baseline\.json$',  # stores hashes of ignored findings -- scanning it
                                     # creates a self-referential false positive (a hash
                                     # sitting next to the word "key" in a reason note
                                     # looks exactly like a high-entropy secret)
]
