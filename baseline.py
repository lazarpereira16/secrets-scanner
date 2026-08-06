"""
baseline.py

Lets you mark specific findings as accepted/false-positive so repeated
scans don't keep flagging the same known-okay thing (e.g. a fake API key
in a test fixture, or an example key in documentation).

Design: stores a SHA-256 hash of each ignored secret value, never the
value itself. This means .secrets_baseline.json is safe to commit to the
repo it's protecting -- it doesn't itself become a place secrets are
stored in the clear.
"""

import hashlib
import json
import os

BASELINE_FILENAME = ".secrets_baseline.json"


def _hash_value(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_baseline(repo_dir: str) -> set:
    """Returns the set of ignored secret-value hashes for this repo."""
    path = os.path.join(repo_dir, BASELINE_FILENAME)
    if not os.path.exists(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return set(data.get("ignored_hashes", []))
    except (json.JSONDecodeError, OSError):
        return set()  # a corrupted baseline should never crash a scan -- just means nothing's suppressed


def add_to_baseline(repo_dir: str, value: str, reason: str = ""):
    """Adds a secret value's hash to the baseline so future scans skip it."""
    path = os.path.join(repo_dir, BASELINE_FILENAME)
    data = {"ignored_hashes": [], "notes": {}}
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            pass

    value_hash = _hash_value(value)
    if value_hash not in data.get("ignored_hashes", []):
        data.setdefault("ignored_hashes", []).append(value_hash)
    if reason:
        data.setdefault("notes", {})[value_hash] = reason

    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def filter_baselined(findings: list, ignored_hashes: set) -> list:
    """Removes findings whose matched value is in the baseline."""
    if not ignored_hashes:
        return findings
    return [f for f in findings if _hash_value(f["matched_value"]) not in ignored_hashes]
