# Secrets Scanner

Scans a git repository for accidentally committed secrets -- both in the
current working tree AND in git history (where a "removed" secret often
still lives forever, retrievable by anyone with clone access).

## Why this is worth building (not just running a tool)

Existing tools like `truffleHog` and `gitleaks` do this well in production.
Building your own version isn't about beating them -- it's about
understanding the two hard problems any secrets scanner has to solve:

1. **Known formats are easy, unknown ones aren't.** An AWS key has a fixed,
   recognizable shape (`AKIA` + 16 characters). A custom internal API token
   doesn't. You need pattern matching for the first case and statistical
   detection (entropy) for the second -- and combining them well, without
   drowning in false positives, is the actual engineering problem.
2. **"Removed" doesn't mean "gone."** Most people who accidentally commit
   a secret just delete it in the next commit and move on. It's still in
   history. A scanner that only checks current files gives false confidence.

## Quick start

```bash
pip install -r requirements.txt

# Scan current files only
python3 cli.py scan /path/to/repo

# Scan git history only (catches "removed" secrets)
python3 cli.py scan-history /path/to/repo

# Both (recommended)
python3 cli.py scan-all /path/to/repo

# CI-friendly: exit code 1 if anything critical is found
python3 cli.py scan-all /path/to/repo --fail-on-critical

# JSON output for piping elsewhere
python3 cli.py scan-all /path/to/repo --json results.json
```

## How detection works

**Two independent layers, combined:**

- **Pattern matching** (`patterns.py`) -- 14 regexes for known secret
  formats: AWS keys, GitHub/GitLab tokens, Slack tokens/webhooks, Stripe
  keys, Google API keys, Twilio keys, private key blocks, JWTs, basic-auth
  URLs, and generic `key = "..."` / `password = "..."` assignments.
- **Entropy detection** (`entropy.py`) -- catches secrets that don't match
  any known format, by measuring how "random" a string looks (Shannon
  entropy). A real secret looks statistically different from normal text
  or code identifiers.

**The key design decision:** entropy detection alone is noisy -- a git
commit hash has entropy almost indistinguishable from a real secret. So
entropy-based findings only get reported when the surrounding line also
contains a contextual keyword (`key`, `secret`, `token`, `password`, etc).
This was found and fixed during development by testing against a real git
hash -- see the test suite for the regression test that locks this in.

## Project structure

```
patterns.py             Regex signatures for known secret formats
entropy.py                Shannon entropy calculation + contextual candidate extraction
scanner.py                Core scan logic combining both layers, secret masking
file_scanner.py            Walks the current working tree
git_history_scanner.py      Streams `git log -p --all` to scan every commit ever made
baseline.py                 Allowlist for confirmed false positives (stores hashes, not values)
report.py                    Console + JSON output formatting
cli.py                        Main entry point
test_secrets_scanner.py       Automated test suite (pytest) -- 24 tests
```

## Safety

- **Secrets are masked by default** in every report (`AKIA****...****MPLE`).
  Use `--reveal` to see full values -- only do this on your own machine,
  never in shared logs or CI output. `--reveal` prints an explicit warning
  before showing anything.
- **The baseline file stores SHA-256 hashes, never raw secret values** --
  it's safe to commit `.secrets_baseline.json` to the repo it protects.
- **No network calls, anywhere.** This tool only reads local files and
  runs local `git` commands. It doesn't verify whether a found key is
  still active, doesn't check it against any online service, and doesn't
  send anything anywhere. (If you want live-key verification, that's a
  meaningfully different and riskier tool -- see "Extending this project.")
- **Subprocess calls never use `shell=True`** -- all `git` invocations pass
  arguments as a list, so there's no shell-injection risk even from a
  maliciously named file or branch.
- **DoS guards**: file size is capped (2MB) before scanning, git history
  scanning has a timeout (5 min) and can be limited to N recent commits,
  and all regexes use bounded quantifiers (tested against adversarial
  input for ReDoS in the test suite).
- **A single unreadable/corrupted file never crashes the whole scan** --
  errors are caught per-file and per-commit.

## What happens if you find a real secret

Finding it is only step one. If a scan turns up something real:

1. **Rotate/revoke it immediately** at the provider (AWS IAM console,
   GitHub token settings, etc.) -- assume it's compromised the moment it
   was committed, regardless of whether the repo is public or private.
2. Removing it from the current file is NOT enough (that's the whole point
   of this tool) -- you need to remove it from history too, with
   `git filter-repo` or the BFG Repo-Cleaner, then force-push and have
   every collaborator re-clone.
3. Add the *rotated* key's pattern to `.gitignore`'d config, use
   environment variables or a secrets manager, and consider adding a
   pre-commit hook that runs this scanner before every commit.

## Extending this project

- **Pre-commit hook**: wire `cli.py scan --fail-on-critical` into
  `.git/hooks/pre-commit` to block commits containing secrets before they
  ever reach history in the first place.
- **CI integration**: run `scan-all --fail-on-critical` in your CI pipeline.
- **More secret types**: add a regex to `patterns.py` -- e.g. Azure keys,
  npm tokens, database connection strings for specific providers.
- **Verify findings are live** (careful -- this is a bigger step): query
  the relevant provider's API to check if a found key is still active
  before alerting. This adds real complexity (network calls, rate limits,
  handling revoked-vs-active) and is worth treating as a deliberate v2,
  not bolted on casually.
