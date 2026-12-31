# npm-publish-audit

Finds the CI jobs that publish to npm with a token, which stop working when npm removes direct publishing from bypass-2FA granular access tokens, and checks whether each job can switch to trusted publishing (OIDC). It reads GitHub Actions, GitLab CI and CircleCI files, `.npmrc` and `package.json`. It flags self-hosted runners, a missing `id-token: write` or `id_tokens` audience, Node and npm versions that are too old, a `repository.url` that does not match, tokens used for both install and publish, and tokens committed to `.npmrc`.

## The gap

Since 31 July 2026, npm granular access tokens with "bypass 2FA" can no longer manage tokens, maintainers, package access or trusted publishing settings. GitHub said the next step is that these tokens "will also lose direct publish". After that they can only read private packages and stage a publish, which a maintainer approves with 2FA. GitHub's July and September changelogs give January 2027 as the target [1][2]. Reporting from December 2026, citing a 14 December GitHub changelog, gives 28 February 2027, still as a target [4]. Either way, release pipelines that run `npm publish` with `NODE_AUTH_TOKEN` or `NPM_TOKEN` will start failing within weeks.

The replacement is trusted publishing, but it has conditions that many pipelines do not meet [3]:

- It runs only on GitHub-hosted runners, GitLab.com shared runners and CircleCI cloud. "Self-hosted runners are not currently supported."
- It needs npm CLI 11.5.1 or later and Node 22.14.0 or later.
- GitHub jobs need `id-token: write`. With reusable workflows, both the caller and the called workflow need it. GitLab jobs need an `id_tokens` entry with `aud: "npm:registry.npmjs.org"`.
- `repository.url` in `package.json` must exactly match the repository. All fields are case-sensitive, and npm does not check the settings when you save them. A mismatch only shows up as `ENEEDAUTH` on the next release.
- Trusted publishing does not cover `npm install`. Private dependencies still need a read-only token, which should not be the publish token.

The fallback for jobs that cannot use OIDC is a "Read and write (stage only)" token with `npm stage publish` (npm CLI 11.15.0 or later) and a maintainer approving the release [2]. Finding every publish job across repositories and checking these conditions by hand is slow, and the failures show up on release day. This tool checks them ahead of time.

## What it does

It reads files only. It never runs npm, never reads the npm website's settings and never uses the network.

| Rule | Severity | What it means |
|---|---|---|
| `token-direct-publish` | high | A job runs `npm publish`, `pnpm publish`, `yarn npm publish`, `changeset publish`, `lerna publish`, `semantic-release` or `JS-DevTools/npm-publish` with an npm token. It breaks when direct token publishing ends |
| `self-hosted-runner` | high | The publish job runs on a self-hosted GitHub runner or a CircleCI self-hosted `resource_class`, so it has no OIDC path |
| `wrong-oidc-audience` | high | GitLab `id_tokens` exist, but none has the audience `npm:registry.npmjs.org` |
| `npmrc-literal-token` | high | A committed `.npmrc` holds a literal `_authToken`, `_auth` or `_password` (masked in output) |
| `missing-oidc` | high / medium | The publish job has no `id-token: write`, no GitLab `id_tokens` and no CircleCI `oidc get`. High if it has no token either, medium if it still uses a token |
| `reusable-caller-no-id-token` | medium | A job calls a local reusable workflow that publishes, without `id-token: write` |
| `node-too-old` | medium | `setup-node` or the GitLab `node:` image is older than 22.14.0 |
| `npm-too-old` | medium | The job installs an npm version older than 11.5.1 |
| `shared-token` | medium | The same token is used for `npm ci`/`install` and for publishing |
| `repo-url-mismatch` | medium | `repository.url` does not match `--repo` or the `origin` in `.git/config` |
| `repo-url-missing` | medium | A public package has no `repository.url` |
| `npm-maybe-old` | low | Node below 24, and the job does not upgrade npm |
| `runner-unverified` | low | Runner labels, groups or GitLab tags that may not be GitHub-hosted or GitLab.com shared runners |
| `unreadable` | low | A `package.json` that is not valid JSON |
| `provenance-disabled` | info | `--provenance=false`, `provenance=false` in `.npmrc`, or `publishConfig.provenance: false` |

A job that only runs `npm stage publish` is the documented fallback and is not flagged. Private packages (`"private": true`) are skipped.

## Install

Python 3.9 or later and PyYAML.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/016-npm-publish-audit
python3 -m pip install -r requirements.txt
python3 npm_publish_audit.py --help
```

## Usage

```bash
python3 npm_publish_audit.py [paths ...] [--repo URL|owner/name] [--fail-on {info,low,medium,high}] [--json]
```

Scan a checkout. The expected repository comes from `.git/config`, or you can pass it:

```bash
python3 npm_publish_audit.py . --repo acme/monorepo
```

Output from the synthetic `tests/fixtures/repo` project (shortened):

```text
$ python3 npm_publish_audit.py tests/fixtures/repo --repo acme/monorepo
[HIGH] npmrc-literal-token: .npmrc:2
    a literal npm credential (fake…) is committed; revoke it and read it from ${NPM_TOKEN} instead, or drop it if trusted publishing replaces it
[HIGH] self-hosted-runner: .github/workflows/release.yml:publish
    publishes from a self-hosted runner; npm trusted publishing does not support self-hosted runners yet, so this job has no OIDC path when token publishing ends
[HIGH] token-direct-publish: .github/workflows/release.yml:publish
    publishes directly with an npm token (NPM_TOKEN); npm is ending direct publish for bypass-2FA tokens, so move to trusted publishing, or a stage-only token with `npm stage publish`
[HIGH] wrong-oidc-audience: .gitlab-ci.yml:publish-oidc-wrong-aud
    id_tokens audiences ['https://gitlab.com'] do not include 'npm:registry.npmjs.org'; npm rejects the token
[MEDIUM] node-too-old: .gitlab-ci.yml:publish-npm
    Node 22.12 is older than 22.14.0, the minimum for trusted publishing
[MEDIUM] repo-url-mismatch: packages/web/package.json
    @acme/web: repository.url 'git+https://github.com/acme/Web-Old.git' does not match https://github.com/acme/monorepo; trusted publishing compares them exactly (case-sensitive)
[MEDIUM] reusable-caller-no-id-token: .github/workflows/call-release.yml:release
    calls ./.github/workflows/reusable-publish.yml, which publishes to npm, without id-token: write; with trusted publishing both the caller and the called workflow need it
[MEDIUM] shared-token: .github/workflows/release.yml:publish
    the same token (NPM_TOKEN) installs and publishes; use a separate read-only token for installs, since trusted publishing does not cover npm install
...
6 publish job(s) checked; 8 high, 10 medium, 3 low, 1 info
```

`--json` prints `{"publish_jobs": N, "counts": {...}, "findings": [{"rule", "severity", "path", "message"}]}`. Exit codes: `0` no findings at or above `--fail-on` (default `medium`), `1` findings, `2` usage error.

A publish job that passes, for GitHub Actions:

```yaml
permissions:
  contents: read
  id-token: write
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "24"
          registry-url: https://registry.npmjs.org
      - run: npm ci
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_READ_TOKEN }}   # read-only, for private deps
      - run: npm publish
```

And for GitLab CI:

```yaml
publish:
  image: node:24
  id_tokens:
    NPM_ID_TOKEN:
      aud: "npm:registry.npmjs.org"
  script:
    - npm install -g npm@latest
    - npm ci
    - npm publish
```

## CI usage

GitLab CI, as a gate in every repository that publishes packages:

```yaml
npm-publish-audit:
  stage: test
  image: python:3.13
  script:
    - git clone --depth 1 https://github.com/A-m-anuel/daily-security-tools /tmp/dst
    - pip install -r /tmp/dst/tools/016-npm-publish-audit/requirements.txt
    - python3 /tmp/dst/tools/016-npm-publish-audit/npm_publish_audit.py . --repo "$CI_PROJECT_URL" --json > npm-publish-audit.json
  artifacts:
    when: always
    paths: [npm-publish-audit.json]
```

GitHub Actions:

```yaml
- uses: actions/checkout@v4
- run: git clone --depth 1 https://github.com/A-m-anuel/daily-security-tools /tmp/dst
- run: pip install -r /tmp/dst/tools/016-npm-publish-audit/requirements.txt
- run: python3 /tmp/dst/tools/016-npm-publish-audit/npm_publish_audit.py . --repo "${{ github.server_url }}/${{ github.repository }}"
```

Pin the clone to a commit you have reviewed.

## Limitations

- It cannot see the npm side. It does not know whether a token has "bypass 2FA" set, whether it is stage-only, or whether a trusted publisher is configured for the package and workflow file. Check those in the npm package settings.
- It sees only what is in the files. GitLab `include:` and `extends:`, CircleCI orbs, composite actions, remote reusable workflows and publish commands hidden in shell scripts or `package.json` scripts are not followed.
- A GitLab job with no tags is assumed to run on shared runners. On a self-managed GitLab instance trusted publishing is not available at all.
- `repo-url-mismatch` compares normalized URLs (`git+`, `.git`, SSH and `github:` forms). For a monorepo published from another repository, pass that repository with `--repo`.
- The cutoff date is a target set by GitHub and has already moved once.

## References

1. GitHub Changelog, "Restricting npm bypass-2FA granular access tokens", 31 July 2026. https://github.blog/changelog/2026-07-31-restricting-npm-bypass-2fa-granular-access-tokens
2. GitHub Changelog, "Stage-only npm tokens for safer automation", 18 September 2026. https://github.blog/changelog/2026-09-18-stage-only-npm-tokens-for-safer-automation
3. npm Docs, trusted publishers page (last edited 6 October 2026). https://docs.npmjs.com/trusted-publishers
4. Decryption Digest, article on bypass-2FA tokens losing direct publish in February 2027, 19 December 2026. https://www.decryptiondigest.com/blog/npm-bypass-2fa-tokens-expire-february-2027-trusted-publishing-github-actions
