"""
file_scanner.py

Walks a directory tree and scans each text file's current content for
secrets. This catches secrets sitting in the working tree right now --
git_history_scanner.py separately catches secrets that were committed
and later removed (which this alone would miss).
"""

import os
import re

from patterns import SKIP_PATH_PATTERNS
from scanner import scan_text, MAX_FILE_BYTES

_SKIP_RE = re.compile("|".join(SKIP_PATH_PATTERNS))
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build"}


def _is_binary(filepath: str, sniff_bytes: int = 8000) -> bool:
    """Heuristic: if the first chunk of the file contains a null byte,
    treat it as binary and skip it (regex scanning binary content is
    both useless and can be slow for no benefit)."""
    try:
        with open(filepath, "rb") as f:
            chunk = f.read(sniff_bytes)
        return b"\x00" in chunk
    except OSError:
        return True  # unreadable -- treat as skip-worthy, not a crash


def iter_scannable_files(root_dir: str):
    """Yields file paths under root_dir worth scanning."""
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]

        for fname in filenames:
            full_path = os.path.join(dirpath, fname)
            rel_path = os.path.relpath(full_path, root_dir)

            if _SKIP_RE.search(rel_path.replace(os.sep, "/")):
                continue
            if _is_binary(full_path):
                continue

            try:
                if os.path.getsize(full_path) > MAX_FILE_BYTES:
                    continue  # DoS guard -- see scanner.MAX_FILE_BYTES
            except OSError:
                continue

            yield full_path, rel_path


def scan_directory(root_dir: str) -> list:
    """Scans every text file under root_dir. Returns a flat list of findings."""
    all_findings = []
    for full_path, rel_path in iter_scannable_files(root_dir):
        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except OSError as e:
            continue  # unreadable file -- skip it, don't crash the whole scan

        findings = scan_text(content, source_label=rel_path)
        all_findings.extend(findings)

    return all_findings
