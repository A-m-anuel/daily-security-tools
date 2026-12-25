# pwn-request-audit

Finds GitHub Actions workflows that run code from a fork's pull request in a job that holds secrets. It covers the `workflow_run` and `issue_comment` routes that GitHub's December 2026 default block does not cover, and it follows the PR's commit through artifacts and job outputs.

## The gap

On 2 December 2026 GitHub began to "block `pull_request_target` events by default in all public repositories" [2]. Since June, `actions/checkout` v7 has also refused to fetch fork PR code in `pull_request_target` and `workflow_run` jobs. For `workflow_run` it does so only when the triggering event is a `pull_request*` event, and only for a `ref` or `repository` that resolves to the fork's head [3]. Neither change covers:

- `workflow_run` jobs that take the SHA or repository from an artifact the PR run uploaded, or from another job's outputs,
- `issue_comment` jobs ("pwn requests triggered in other event types besides `pull_request_target` (such as `issue_comment`) will not be blocked by this change" [3]),
- `git fetch` / `gh pr checkout` in a script, and the `allow-unsafe-pr-checkout: true` opt-out [3][4],
- private and internal repositories, which the default block does not touch [2].

Those are the routes that worked between 18 and 20 December 2026. Disposable accounts opened PRs against Gemini CLI, Genesis, tRPC, Supabase and others. StepSecurity reports that in Gemini CLI a `workflow_run` job "checks out the fork's commit and runs `npm run test:always_passing_evals`" with `GEMINI_API_KEY` in its environment, and that "the attacker never edited a workflow file in the two jobs that ran" [1]. In Genesis, a `workflow_run` job checked out the fork with `allow-unsafe-pr-checkout: true` and ran a malicious Python build backend during `uv pip install` [1]. The attempts that relied on `pull_request_target` "were reportedly blocked by GitHub's newer default protections" [5]. As of 22 December, Genesis had shipped only a partial fix and Gemini CLI's workflow file had not changed [6].

GitHub's own guidance says the same: "Any event that runs with secrets can introduce a pwn request if it checks out or downloads and executes untrusted code", and a `workflow_run` workflow "should treat artifacts uploaded by other workflows as untrusted data" [4]. A separate December case, in PKU-Alignment/safe-rlhf, used `secrets: inherit` and a `toJSON(secrets)` dump on an attacker-registered self-hosted runner [7]. Those two patterns are checked too.

## What it does

It reads `.github/workflows/*.yml` as data (PyYAML `SafeLoader`, no expression evaluation). For each workflow triggered by `workflow_run`, `issue_comment` or `pull_request_target`:

| Rule | Meaning | Severity |
|---|---|---|
| `untrusted-checkout` | `actions/checkout` with a `ref`/`repository` from the PR head (`workflow_run.head_sha`, `pull_request.head.*`, `refs/pull/…`, `issue.number`) | high if a `run:` or local `./` action follows, else medium |
| `artifact-derived-checkout` | Same, but the ref comes from a job or step output that was filled from a downloaded artifact or from the PR head. Followed across any number of `needs:` hops | high / medium |
| `unsafe-checkout-optout` | `allow-unsafe-pr-checkout: true` on a privileged trigger | high |
| `shell-pr-checkout` | A script runs `gh pr checkout`, or `git fetch … pull/` plus `git checkout`/`switch`/`worktree add` | high |
| `shell-pr-fetch` | A script fetches the PR (`git fetch … pull/`) but does not check it out. Fine as data, worth a look | medium |
| `expression-injection` | `${{ … }}` with an author-controlled string (branch name, run title, commit message, PR title/body, comment body) inside `run:` | high |
| `self-hosted-untrusted` | Fork code runs on a `self-hosted` runner | high |
| `artifact-in-workspace` | `download-artifact` without `path:` unpacks into the workspace, then code runs | medium |
| `spoofable-gate` | A job `if:` trusts the run title, branch name or commit message, which the PR author picks | medium |
| `inherit-in-privileged` | A reusable workflow gets `secrets: inherit` on a privileged trigger | medium |
| `secrets-dump` | `toJSON(secrets)` anywhere (any trigger) | high |
| `agent-open-to-all` | An action input `allowed_non_write_users: '*'` lets any GitHub user drive an AI agent with the job's secrets (high on privileged triggers, medium otherwise) | high / medium |
| `parse-error` | The file is not valid YAML | low |

Each checkout finding lists the secrets the job can reach (`secrets.*`, `secrets: inherit`, `id-token: write`).

Guards lower a checkout finding to **low**, because they are the fixes GitHub and the reports recommend:

- a same-repository check (`head_repository.full_name == github.repository`, `head.repo.fork == false`) or an `author_association` check for OWNER/MEMBER/COLLABORATOR, on the job or on a job it `needs` (unless the job uses `always()`, `!cancelled()` or `failure()`, which run it anyway),
- an `environment:` on the job or on a job it needs. The message says it is safe only if that environment requires reviewers, which the YAML cannot show.

## Install

Python 3.10 or newer and PyYAML.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/010-pwn-request-audit
python3 -m pip install -r requirements.txt
python3 pwn_request_audit.py --help
```

## Usage

```bash
# A repository root (reads .github/workflows), a folder, or single files
python3 pwn_request_audit.py .
python3 pwn_request_audit.py ~/src/*/          # many checkouts at once
python3 pwn_request_audit.py .github/workflows/e2e.yml

# JSON, fail only on high, skip a rule
python3 pwn_request_audit.py . --json --fail-on high --ignore shell-pr-fetch
```

Against the synthetic fixtures (`tests/fixtures/vulnerable`):

```text
$ cd tests/fixtures && python3 ../../pwn_request_audit.py vulnerable
Scanned 5 workflow file(s).
HIGH   agent-open-to-all          vulnerable/.github/workflows/agent-review.yml:13 [job review]
       example/ai-agent-action@v1 sets allowed_non_write_users: '*', so any GitHub user can drive the agent with this job's secrets
HIGH   artifact-derived-checkout  vulnerable/.github/workflows/chained-e2e.yml:28 [job evals]
       workflow_run job checks out a ref from job 'parse_run_context' (taken from a downloaded artifact), then runs 2 step(s) after it; secrets reachable: EXAMPLE_API_KEY
HIGH   secrets-dump               vulnerable/.github/workflows/comment-run.yml:8 [job build]
       toJSON(secrets) exposes every secret to one step, as in the December 2026 safe-rlhf secret theft
HIGH   shell-pr-checkout          vulnerable/.github/workflows/comment-run.yml:12 [job build]
       script checks out pull request code ('gh pr checkout') on issue_comment, outside checkout's fork protection
HIGH   self-hosted-untrusted      vulnerable/.github/workflows/plugin-tests.yml:9 [job plugin]
       fork code runs on a self-hosted runner, which can keep state between jobs
HIGH   unsafe-checkout-optout     vulnerable/.github/workflows/plugin-tests.yml:12 [job plugin]
       allow-unsafe-pr-checkout: true turns off checkout's fork protection on workflow_run
HIGH   untrusted-checkout         vulnerable/.github/workflows/plugin-tests.yml:12 [job plugin]
       workflow_run job checks out the pull request's head commit, then runs 2 step(s) after it; secrets reachable: EXAMPLE_PLUGIN_READ_TOKEN
HIGH   expression-injection       vulnerable/.github/workflows/plugin-tests.yml:23 [job plugin]
       '${{github.event.workflow_run.head_branch}}' is pasted into a shell script; the PR author controls it. Pass it through env instead
MEDIUM untrusted-checkout         vulnerable/.github/workflows/agent-review.yml:10 [job review]
       pull_request_target job checks out the pull request's head commit; secrets reachable: EXAMPLE_AGENT_KEY
MEDIUM inherit-in-privileged      vulnerable/.github/workflows/comment-run.yml:19 [job deploy-preview]
       reusable workflow gets every secret (secrets: inherit) on issue_comment
MEDIUM spoofable-gate             vulnerable/.github/workflows/plugin-tests.yml:9 [job plugin]
       job condition 'startsWith(github.event.workflow_run.display_title, 'Ready')' uses a field the PR author chooses
MEDIUM artifact-in-workspace      vulnerable/.github/workflows/report.yml:12 [job report]
       artifact from the triggering run is unpacked into the workspace before code runs; it can overwrite scripts or config
Summary: 8 high, 4 medium, 0 low, 0 info
$ echo $?
1
```

The safe fixtures (`pull_request` CI, a labeler on `pull_request_target`, a `workflow_run` report that reads its artifact from `$RUNNER_TEMP`, and a same-repository-guarded deploy) exit 0 with one low finding for the guarded deploy.

JSON:

```json
{
  "scanned": 1,
  "findings": [
    {
      "severity": "high",
      "rule": "artifact-derived-checkout",
      "path": "vulnerable/.github/workflows/chained-e2e.yml",
      "line": 28,
      "job": "evals",
      "message": "workflow_run job checks out a ref from job 'parse_run_context' (taken from a downloaded artifact), then runs 2 step(s) after it; secrets reachable: EXAMPLE_API_KEY"
    }
  ]
}
```

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` a path does not exist.

During development it was also run against the current workflows of several public repositories named in the reports. Its gate detection picked up the maintainer-approval environment that one project added after the incident. Results for third-party repositories are not reproduced here.

## Fixing what it finds

From GitHub's guidance and the reports [1][3][4]:

- Run fork code under `pull_request`, which has no secrets and a read-only token. Use the privileged trigger only for a follow-up that reads results as data.
- In `workflow_run`, download artifacts to `$RUNNER_TEMP`, never into the workspace. Never take a SHA or repository from them to check out and run.
- If you must run fork code with secrets, put the job behind an environment with required reviewers, and give it only the one secret it needs.
- Pass author-controlled strings through `env:` and quote them in the script. Do not paste them in with `${{ }}`.
- Rotate anything an affected job could read. That is the reports' first step [1].

## CI usage

GitLab CI, for a GitHub-hosted mirror or a monorepo that keeps `.github/workflows`:

```yaml
pwn-request-audit:
  stage: test
  image: python:3.13-slim
  script:
    - pip install -r tools/010-pwn-request-audit/requirements.txt
    - python tools/010-pwn-request-audit/pwn_request_audit.py . --fail-on high
    - python tools/010-pwn-request-audit/pwn_request_audit.py . --json > pwn-request-audit.json || true
  artifacts:
    when: always
    paths: [pwn-request-audit.json]
  rules:
    - changes: [".github/workflows/**/*"]
```

GitHub Actions, on `pull_request` so the audit itself never holds secrets:

```yaml
on:
  pull_request:
    paths: [".github/workflows/**"]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - run: pip install pyyaml
      - run: python tools/010-pwn-request-audit/pwn_request_audit.py . --fail-on high
```

## Limitations

- It reads YAML, not repository settings. It cannot see whether an environment has required reviewers, whether fork runs need approval, or what the Actions event policy allows. Gates are reported as low so they still show up.
- Taint is followed through `with: ref/repository`, job `outputs`, step outputs and a few shell patterns. Code that builds a ref in a script and checks it out with plain `git` is caught only for the patterns above.
- A step "runs code" when it is a `run:` or a local `./` action. A third-party action that executes repository files (a test runner, an AI agent reading the repo's config) is not counted, so such cases show as medium.
- Reusable workflows are not followed into the called file, and composite actions are not read.
- It does not cover preview-build platforms (Vercel, Netlify), which ran attacker build commands in the same campaign without any workflow [1].
- Expressions are matched with regular expressions, not evaluated. `toJSON(github.event)` and similar dumps are not flagged.

## Tests

```bash
python3 -m pytest -q
```

18 tests over synthetic workflows (`tests/fixtures`) and inline YAML. No test uses the network. Secret names in the fixtures are placeholders.

## References

1. StepSecurity blog, report on the massimotest2028 pull request attack, 20 December 2026. https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack
2. GitHub Changelog, "pull_request_target blocked by default December 2", 2 November 2026. https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2
3. GitHub Changelog, "Safer pull_request_target defaults for GitHub Actions checkout", 18 June 2026. https://github.blog/changelog/2026-06-18-safer-pull_request_target-defaults-for-github-actions-checkout
4. GitHub Docs, "Securely using pull_request_target". https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target
5. Mallory, "Mass Pull-Request Campaign Executed Malicious CI and Preview-Build Code", December 2026. https://mallory.ai/stories/01a290c5-4f4d-774e-a404-8419c1367906
6. Barrack AI, "Fork PR Attack: Gemini CLI's Exploited Workflow Is Still Unchanged", 22 December 2026. https://blog.barrack.ai/fork-pr-attack-gemini-cli-workflow-unchanged/
7. explainx, summary of SafeDep's report on the PKU-Alignment/safe-rlhf secret theft, 17 December 2026. https://explainx.ai/blog/artex-ai-pentest-agent-github-actions-supply-chain-attack-safe-rlhf-safedep-december-2026
