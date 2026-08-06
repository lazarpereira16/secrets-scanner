"""
test_secrets_scanner.py

Run with:
    pip install pytest
    pytest test_secrets_scanner.py -v
"""

import os
import shutil
import subprocess
import tempfile
import time

import pytest

from scanner import scan_text, mask_secret
from entropy import shannon_entropy, find_high_entropy_strings
from baseline import add_to_baseline, load_baseline, filter_baselined
from git_history_scanner import scan_git_history, is_git_repo
from file_scanner import scan_directory


# --- Pattern detection tests ---------------------------------------------

def test_aws_key_detected():
    findings = scan_text('aws_access_key = "AKIAIOSFODNN7EXAMPLE"')
    assert any(f["rule"] == "aws_access_key_id" for f in findings)


def test_github_token_detected():
    findings = scan_text('token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz12"')
    assert any(f["rule"] == "github_token" for f in findings)


def test_private_key_block_detected():
    findings = scan_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...")
    assert any(f["rule"] == "private_key_block" for f in findings)


def test_basic_auth_url_detected():
    findings = scan_text('url = "postgres://admin:hunter2pass@db.example.com:5432/prod"')
    assert any(f["rule"] == "basic_auth_url" for f in findings)


def test_stripe_key_detected():
    findings = scan_text('STRIPE_KEY = "sk_live_51J8x9kFakeKeyForTesting12345"')
    assert any(f["rule"] == "stripe_key" for f in findings)


# --- False positive prevention -------------------------------------------

def test_git_hash_not_flagged_without_context():
    """A git commit hash has entropy close to a real secret, but should
    NOT be flagged when there's no contextual keyword (key/secret/token/etc)
    on the same line -- this is the core false-positive fix."""
    findings = scan_text('commit_ref = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"')
    assert len(findings) == 0


def test_normal_prose_not_flagged():
    findings = scan_text("The quick brown fox jumps over the lazy dog near the riverbank.")
    assert len(findings) == 0


def test_person_name_and_bio_not_flagged():
    findings = scan_text('name = "John Smith"\nbio = "loves hiking and coffee"')
    assert len(findings) == 0


def test_uuid_not_flagged():
    findings = scan_text('request_id = "550e8400-e29b-41d4-a716-446655440000"')
    assert len(findings) == 0


def test_camelcase_identifier_not_flagged():
    findings = scan_text("function getUserAccountBalanceFromDatabase() { return 0; }")
    assert len(findings) == 0


# --- Masking tests ---------------------------------------------------------

def test_secret_is_masked_by_default():
    secret = "AKIAIOSFODNN7EXAMPLE"
    masked = mask_secret(secret)
    assert masked != secret
    assert secret[:4] in masked
    assert secret[-4:] in masked
    assert "*" in masked


def test_reveal_shows_full_value():
    secret = "AKIAIOSFODNN7EXAMPLE"
    assert mask_secret(secret, reveal=True) == secret


def test_short_secret_fully_masked():
    masked = mask_secret("abc123")
    assert "*" in masked
    assert "abc123" not in masked


# --- Baseline / allowlist tests ---------------------------------------------

def test_baseline_suppresses_known_finding(tmp_path):
    repo_dir = str(tmp_path)
    secret_value = "AKIAIOSFODNN7EXAMPLE"
    add_to_baseline(repo_dir, secret_value, reason="docs example key")

    findings = [{"matched_value": secret_value, "rule": "aws_access_key_id"}]
    filtered = filter_baselined(findings, load_baseline(repo_dir))
    assert len(filtered) == 0


def test_baseline_only_suppresses_exact_match(tmp_path):
    repo_dir = str(tmp_path)
    add_to_baseline(repo_dir, "AKIAIOSFODNN7EXAMPLE")

    findings = [{"matched_value": "AKIADIFFERENTKEY12345", "rule": "aws_access_key_id"}]
    filtered = filter_baselined(findings, load_baseline(repo_dir))
    assert len(filtered) == 1  # different secret, not suppressed


def test_baseline_never_stores_raw_value(tmp_path):
    repo_dir = str(tmp_path)
    secret_value = "AKIAIOSFODNN7EXAMPLE"
    add_to_baseline(repo_dir, secret_value)

    baseline_file = tmp_path / ".secrets_baseline.json"
    content = baseline_file.read_text()
    assert secret_value not in content  # only a hash should ever be written


def test_baseline_file_itself_not_flagged_by_scanner(tmp_path):
    """Regression test for a real bug found during development: the
    baseline file's stored hashes were themselves high-entropy strings
    that got flagged when a 'reason' note contained a context keyword."""
    repo_dir = str(tmp_path)
    add_to_baseline(repo_dir, "AKIAIOSFODNN7EXAMPLE", reason="this is the AWS docs example key")

    findings = scan_directory(repo_dir)
    assert len(findings) == 0


# --- Git history scanning tests ---------------------------------------------

@pytest.fixture
def git_repo_with_removed_secret():
    """Creates a temp git repo where a secret was committed, then removed
    in a later commit -- the classic leak scenario."""
    repo_dir = tempfile.mkdtemp()
    try:
        subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_dir, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_dir, check=True)

        config_path = os.path.join(repo_dir, "config.py")
        with open(config_path, "w") as f:
            f.write('aws_access_key = "AKIAIOSFODNN7EXAMPLE"\n')
        subprocess.run(["git", "add", "config.py"], cwd=repo_dir, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "add config"], cwd=repo_dir, check=True)

        with open(config_path, "w") as f:
            f.write('aws_access_key = os.environ["AWS_ACCESS_KEY"]\n')
        subprocess.run(["git", "add", "config.py"], cwd=repo_dir, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "remove secret"], cwd=repo_dir, check=True)

        yield repo_dir
    finally:
        shutil.rmtree(repo_dir, ignore_errors=True)


def test_file_scanner_misses_secret_removed_from_current_tree(git_repo_with_removed_secret):
    findings = scan_directory(git_repo_with_removed_secret)
    assert len(findings) == 0


def test_history_scanner_finds_secret_still_in_history(git_repo_with_removed_secret):
    findings = scan_git_history(git_repo_with_removed_secret)
    assert any(f["rule"] == "aws_access_key_id" for f in findings)


def test_is_git_repo_detects_non_repo(tmp_path):
    assert is_git_repo(str(tmp_path)) is False


def test_is_git_repo_detects_real_repo(git_repo_with_removed_secret):
    assert is_git_repo(git_repo_with_removed_secret) is True


def test_scan_history_raises_clear_error_on_non_repo(tmp_path):
    with pytest.raises(ValueError):
        scan_git_history(str(tmp_path))


# --- Performance / ReDoS guard tests ----------------------------------------

def test_no_catastrophic_backtracking_on_adversarial_input():
    pathological = "a" * 50000 + "=" * 10000 + ":" * 10000
    pathological += "AKIA" + "A" * 10000
    pathological += "-----BEGIN " + "X" * 10000

    start = time.time()
    scan_text(pathological)
    elapsed = time.time() - start
    assert elapsed < 5.0, f"Scan took {elapsed:.1f}s -- possible ReDoS"


def test_huge_content_is_capped():
    from scanner import MAX_FILE_BYTES
    huge = "a" * (MAX_FILE_BYTES + 100_000)
    start = time.time()
    scan_text(huge)
    elapsed = time.time() - start
    assert elapsed < 5.0


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
