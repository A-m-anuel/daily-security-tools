# ci-log-decode

Finds secrets that were printed to CI job logs in encoded form, where log masking does not catch them.

## The gap

CI platforms mask a secret when its registered value appears in the log. Encode the value first and there is nothing to match.

On 15 December 2026, Socket reported that attackers had pushed commits to the public `bex-co/bex` repository that did this. The injected code collected environment variables and Kubernetes secrets, compressed and Base64-encoded them, and printed them to the public GitHub Actions log in tagged 4,000-character chunks [1]. The Hacker News also describes a later stage that printed hex, reversed and "dot" variants [2]. No outbound connection was needed, so egress filtering would not have helped.

GitHub's documentation says that redaction is not guaranteed, because a secret can be transformed in many ways [3]. A scanner that only searches the raw log text has the same blind spot.

## What it does

1. Removes ANSI codes and GitHub/GitLab timestamps.
2. Reassembles payloads that were split over several lines, with or without a prefix, even when other output is mixed in.
3. Decodes hex, Base64 (standard and URL-safe), gzip, zlib, UTF-16, reversed text and character-separated text, including nested combinations.
4. Looks in the result for provider tokens, private keys, Kubernetes secrets, kubeconfig credentials and `NAME=value` style credentials.
5. Reports large blobs that it cannot decode, since they may be encrypted.

It works offline and **never prints a secret value**, only the rule, location, encoding and variable names.

| Severity | Meaning |
|---|---|
| critical | credential found after decoding |
| high | provider token or private key in plain text |
| medium | large blob that could not be decoded |

## Install

Python 3.10 or newer. No dependencies.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/001-ci-log-decode
python3 ci_log_decode.py --help
```

## Usage

Scan a file, a directory, a `.gz`, the `.zip` from GitHub's log download, or stdin:

```bash
python3 ci_log_decode.py tests/fixtures
```

```text
CRITICAL tests/fixtures/chunked.log:3-7  credential-assignment  [base64+gzip]  names: env:DEMO_API_TOKEN, env:DEMO_DB_PASSWORD
CRITICAL tests/fixtures/variants.log:2  credential-assignment  [hex]  names: DB_PASSWORD
CRITICAL tests/fixtures/variants.log:3  credential-assignment  [reversed+base64]  names: DB_PASSWORD
CRITICAL tests/fixtures/variants.log:4  credential-assignment  [separated]  names: DB_PASSWORD
CRITICAL tests/fixtures/variants.log:5  credential-assignment  [base64+base64]  names: DB_PASSWORD
3 log(s) scanned, 5 finding(s)
```

```bash
# Scan one GitHub Actions run
gh run view RUN_ID --log | cut -f3- | python3 ci_log_decode.py -

# Also search for a secret that has no recognisable format
python3 ci_log_decode.py job.log --env DB_PASSWORD

# JSON output, and fail on undecodable blobs too
python3 ci_log_decode.py logs.zip --json --fail-on medium
```

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` findings, `2` error.

If it finds something, remove the code that printed it first, then rotate the credential. Deleting the log does not undo the exposure.

## CI usage

A job cannot read its own finished log, so scan from a later job or on a schedule. Both examples expect `ci_log_decode.py` in your repository under `tools/`.

**GitLab CI** (`LOG_READ_TOKEN` is a masked project access token with the `read_api` scope):

```yaml
scan-job-logs:
  stage: .post
  image: python:3.13-alpine
  when: always
  before_script:
    - apk add --no-cache curl jq
  script:
    - mkdir logs
    - |
      api="$CI_API_V4_URL/projects/$CI_PROJECT_ID"
      curl -fsS -H "PRIVATE-TOKEN: $LOG_READ_TOKEN" \
        "$api/pipelines/$CI_PIPELINE_ID/jobs?per_page=100" > jobs.json
      for id in $(jq -r '.[] | select(.finished_at != null) | .id' jobs.json); do
        curl -fsSL -H "PRIVATE-TOKEN: $LOG_READ_TOKEN" "$api/jobs/$id/trace" -o "logs/$id.log"
      done
    - python3 tools/ci_log_decode.py logs
```

**GitHub Actions** (replace `CI` with the name of the workflow to check):

```yaml
name: scan-logs
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  actions: read
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      - env:
          GH_TOKEN: ${{ github.token }}
          RUN_ID: ${{ github.event.workflow_run.id }}
        run: |
          gh api "repos/$GITHUB_REPOSITORY/actions/runs/$RUN_ID/logs" > logs.zip
          python3 tools/ci_log_decode.py logs.zip
```

## Limitations

- It detects a leak after it happened. It does not prevent one.
- Encrypted payloads can only be reported as undecodable blobs, at medium severity.
- Not decoded: XOR, Base32, Base85, `xxd`/`od` dumps, brotli, zstd and custom alphabets.
- Split payloads are recognised only when chunks are at least 40 characters and of equal length, apart from the last.
- `NAME=value` credentials in plain text are not reported, because raw logs are too noisy. Use a regular secret scanner for those.
- An attacker who can change the pipeline can also remove the scan job. Run it from a place they cannot edit.

## Tests

```bash
python3 -m pytest -q
```

The sample logs are synthetic and created by `tests/make_fixtures.py`.

## References

1. Socket, [Bex Supply Chain Attack Exfiltrates Cloud and Kubernetes Credentials Through Public GitHub Actions Logs](https://socket.dev/blog/bex-compromise)
2. The Hacker News, [Bex Supply Chain Attack Dumps Production Secrets Into Public GitHub Actions Logs](https://thehackernews.com/2026/12/bex-supply-chain-attack-dumps.html)
3. GitHub Docs, [Secrets](https://docs.github.com/en/enterprise-cloud@latest/actions/concepts/security/secrets)
