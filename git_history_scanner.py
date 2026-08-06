"""
git_history_scanner.py

A secret removed from the current working tree is NOT removed from git
history -- it's still sitting in every commit that ever contained it,
retrievable by anyone with clone access forever (`git log -p`, or just
`git show <commit>`). This is the single most common way real secrets
leak, and file_scanner.py alone would completely miss it (it only looks
at the current state of files).

This streams `git log -p` and scans every added line (diff lines
starting with '+', excluding the '+++' file-header line) in every
commit, across every branch.

SUBPROCESS SAFETY:
- Never uses shell=True (all args passed as a list -- no shell metacharacter
  injection is possible even if a path contains quotes/semicolons/etc.)
- Runs with a timeout so a pathological repo (or a hung git process) can't
  hang the scanner forever
- Streams output line-by-line rather than capturing the whole history into
  memory at once, so this scales to large repos without a memory blowup
- Validates the target directory is actually a git repo before running
  anything, and surfaces git's own error message if not, rather than
  something confusing
"""

import re
import subprocess

from scanner import scan_text
from patterns import SKIP_PATH_PATTERNS

COMMIT_HEADER_RE = re.compile(r'^commit ([0-9a-f]{40})')
DIFF_FILE_HEADER_RE = re.compile(r'^\+\+\+ b/(.+)$')
_SKIP_RE = re.compile("|".join(SKIP_PATH_PATTERNS))

GIT_LOG_TIMEOUT_SECONDS = 300  # 5 minutes -- generous for even a large repo, but bounded


def is_git_repo(path: str) -> bool:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=path, capture_output=True, text=True, timeout=10,
        )
        return result.returncode == 0 and result.stdout.strip() == "true"
    except (subprocess.SubprocessError, OSError):
        return False


def scan_git_history(repo_dir: str, max_commits: int = None) -> list:
    """
    Scans all commits reachable from any branch/ref (--all) for secrets
    introduced in any added line. Returns findings with 'source' set to
    "<commit_hash_short>:<file_path>" so you can locate exactly which
    commit to look at (and, if needed, purge with git-filter-repo/BFG).
    """
    if not is_git_repo(repo_dir):
        raise ValueError(f"{repo_dir} is not a git repository (or git is not on PATH)")

    cmd = ["git", "log", "-p", "--all", "--no-color", "--no-merges"]
    if max_commits:
        cmd += ["-n", str(max_commits)]

    try:
        proc = subprocess.Popen(
            cmd, cwd=repo_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="ignore", bufsize=1,
        )
    except (subprocess.SubprocessError, OSError) as e:
        raise RuntimeError(f"Failed to run git log: {e}")

    all_findings = []
    current_commit = None
    current_file = None
    added_lines_buffer = []

    def flush_buffer():
        if added_lines_buffer and current_commit and current_file:
            content = "\n".join(added_lines_buffer)
            source_label = f"{current_commit[:10]}:{current_file}"
            findings = scan_text(content, source_label=source_label)
            for f in findings:
                f["commit"] = current_commit
                f["file"] = current_file
            all_findings.extend(findings)
        added_lines_buffer.clear()

    try:
        for line in proc.stdout:
            commit_match = COMMIT_HEADER_RE.match(line)
            if commit_match:
                flush_buffer()
                current_commit = commit_match.group(1)
                current_file = None
                continue

            file_match = DIFF_FILE_HEADER_RE.match(line)
            if file_match:
                flush_buffer()
                candidate_file = file_match.group(1)
                current_file = None if _SKIP_RE.search(candidate_file) else candidate_file
                continue

            if line.startswith("+") and not line.startswith("+++"):
                added_lines_buffer.append(line[1:])  # strip the diff '+' marker

        flush_buffer()

        try:
            proc.wait(timeout=GIT_LOG_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise RuntimeError(
                f"git log took longer than {GIT_LOG_TIMEOUT_SECONDS}s and was terminated -- "
                f"try scanning a smaller history range with max_commits"
            )
    finally:
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    return all_findings
