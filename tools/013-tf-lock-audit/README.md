# tf-lock-audit

Finds the places where a Terraform or OpenTofu repository would take a new provider or module release without review: missing or git-ignored lock files, providers that are not in the lock, locks with no or single-platform checksums, `init -upgrade` in CI, and unpinned modules.

## The gap

On 5 December 2026 two HashiCorp automation accounts pushed secret-stealing workflows into about a dozen HashiCorp repositories, including the AWS, Google and Azure Terraform providers, Vault and Packer. Researchers reported that release keys, signing-service credentials and a Terraform Registry sync token left CI. HashiCorp published bulletin HCSEC-2026-64 on 7 December. It found no evidence that published releases were tampered with, and it did not confirm that the signing key was taken. Its advice is to pin versions with dependency lock files, pause automatic upgrades of Terraform and providers, and install only from official channels [1][2]. On 9 December HCP Terraform was suspended, and when it came back on 15 December auto-apply had been turned off for all workspaces [3].

The problem is that a signature check only helps while the signing credentials are trusted. If they are in doubt, what still protects a pipeline is a `.terraform.lock.hcl` whose checksums were recorded before the incident, and CI that refuses to change it. In practice many repositories do not have that:

- The lock file is missing, or listed in `.gitignore`, so every `terraform init` selects and trusts whatever the registry serves at that moment.
- CI runs `terraform init -upgrade`, which according to HashiCorp's documentation makes Terraform "disregard the existing selections and once again select the newest available version matching the version constraint" [4].
- The lock holds a checksum for one platform only. On other platforms init fails, and the usual fix is to regenerate the lock without anyone reviewing the new hashes.
- Modules are not covered at all: "the dependency lock file tracks only *provider* dependencies" [4]. A registry module without a version, or a Git module on `?ref=main`, follows upstream.

Upgrading nothing is not a check. This tool tells you, repository by repository, whether the pinning HashiCorp recommends is really in place.

## What it does

It reads `.tf` files, `.terraform.lock.hcl` files, `.gitignore` files and CI scripts as plain text. It never runs `terraform`, never contacts a registry, and never reads state.

| Rule | Severity | What it means |
|---|---|---|
| `missing-lock-file` | high | A root module (one with a `backend`, `cloud` or `provider` block) uses providers but has no lock file |
| `lock-file-ignored` | high | A `.gitignore` matches the lock file, so it never reaches CI |
| `provider-not-locked` | high | A provider in `required_providers` (or an implied `provider` block) is absent from the lock |
| `lock-without-hashes` | high | A lock entry records a version but no checksums |
| `version-above-hold` | high | A locked version is newer than the hold you set with `--hold` |
| `ci-init-upgrade` | high | CI runs `terraform`/`tofu`/`terragrunt init -upgrade` |
| `unconstrained-provider` | medium | A provider has no version constraint |
| `unpinned-module` | medium | A registry module has no `version`, or a Git module has no `?ref=` |
| `single-platform-lock` | medium | A lock entry has one `h1:` checksum and no `zh:` checksums |
| `open-ended-constraint` | low | A provider constraint is only `>=` with no upper bound |
| `loose-module-version` | low | A registry module uses a range instead of an exact version |
| `mutable-module-ref` | low | A Git module pins a branch or tag instead of a commit SHA |
| `too-few-platforms` | low | Fewer `h1:` checksums than `--min-platforms` |
| `ci-init-not-readonly` | low | CI runs `init` without `-lockfile=readonly` |

Child modules (no backend, no provider configuration, no lock) are checked for constraints and module pins but are not expected to have a lock file.

The hold list is how you freeze providers at what you ran before an incident. Each line is `<provider source> <= <version>`:

```text
# Do not take releases above these until reviewed.
hashicorp/aws <= 6.20.0
registry.terraform.io/hashicorp/random <= 3.6.3
```

The versions above are fixture values, not advice. Use the versions you actually run.

## Install

Python 3.9 or later, standard library only.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/013-tf-lock-audit
python3 tf_lock_audit.py --help
```

## Usage

```bash
python3 tf_lock_audit.py [paths ...] [--hold FILE] [--min-platforms N] [--fail-on {info,low,medium,high}] [--json]
```

Scan a repository with a hold list (output from the `risky` test fixture):

```text
$ python3 tf_lock_audit.py . --hold ../hold.txt
[HIGH] ci-init-upgrade: .github/workflows/plan.yml:7
    CI runs init with -upgrade, which ignores the lock file and takes the newest matching release
[HIGH] lock-file-ignored: .gitignore
    .terraform.lock.hcl is git-ignored, so pinned checksums never reach CI
[HIGH] lock-without-hashes: infra/prod/.terraform.lock.hcl
    registry.terraform.io/hashicorp/random 3.6.3 has no checksums; nothing is verified on install
[HIGH] provider-not-locked: infra/prod/.terraform.lock.hcl
    provider 'hashicorp/google' is required but missing from the lock file
[HIGH] version-above-hold: infra/prod/.terraform.lock.hcl
    registry.terraform.io/hashicorp/aws is locked at 6.21.0, above the hold at 6.20.0; review before applying
[HIGH] missing-lock-file: infra/staging
    root module uses 1 provider(s) but has no .terraform.lock.hcl; every init picks and trusts whatever the registry serves
[MEDIUM] unconstrained-provider: infra/prod
    provider 'hashicorp/google' has no version constraint; any release can be selected
[MEDIUM] unpinned-module: infra/prod
    module 'vpc' (terraform-aws-modules/vpc/aws) has no version; the lock file does not cover modules
[MEDIUM] single-platform-lock: infra/prod/.terraform.lock.hcl
    registry.terraform.io/hashicorp/aws 6.21.0 has 1 h1 checksum(s) and no zh checksums; other platforms fail init and the lock tends to get regenerated without review (fix with `terraform providers lock -platform=...`)
[LOW] mutable-module-ref: infra/prod
    module 'network' (git::https://github.com/example/network.git?ref=main) pins ref 'main', a tag or branch that can move; use a commit SHA
[LOW] ci-init-not-readonly: scripts/deploy.sh:4
    CI runs init without -lockfile=readonly, so a changed lock file is accepted silently
...
6 high, 5 medium, 4 low
```

JSON output for automation:

```text
$ python3 tf_lock_audit.py infra/staging --json
[
  {
    "rule": "missing-lock-file",
    "severity": "high",
    "path": "infra/staging",
    "message": "root module uses 1 provider(s) but has no .terraform.lock.hcl; every init picks and trusts whatever the registry serves"
  }
]
```

Require a checksum for each platform your team and runners use (for example Linux amd64, Linux arm64 and macOS arm64):

```bash
python3 tf_lock_audit.py . --min-platforms 3
```

Exit codes: `0` no findings at or above `--fail-on` (default `medium`), `1` findings, `2` usage error.

Typical fixes:

```bash
terraform providers lock -platform=linux_amd64 -platform=linux_arm64 -platform=darwin_arm64
git add .terraform.lock.hcl          # and remove it from .gitignore
terraform init -input=false -lockfile=readonly   # in CI, instead of -upgrade
```

## CI usage

GitLab CI:

```yaml
tf-lock-audit:
  stage: test
  image: python:3.13
  rules:
    - changes: ["**/*.tf", "**/.terraform.lock.hcl", ".gitlab-ci.yml", ".gitignore"]
  script:
    - git clone --depth 1 https://github.com/A-m-anuel/daily-security-tools /tmp/dst
    - python3 /tmp/dst/tools/013-tf-lock-audit/tf_lock_audit.py . --json > tf-lock-audit.json
  artifacts:
    when: always
    paths: [tf-lock-audit.json]
```

GitHub Actions:

```yaml
- uses: actions/checkout@v4
- run: git clone --depth 1 https://github.com/A-m-anuel/daily-security-tools /tmp/dst
- run: python3 /tmp/dst/tools/013-tf-lock-audit/tf_lock_audit.py . --hold .github/provider-hold.txt
```

Pin the clone to a commit you have reviewed.

## Limitations

- It does not verify checksums against a registry or check signatures. It checks that pinning exists, not that the pinned release is good. A lock committed after a bad release pins the bad release.
- The HCL reader is a small text parser, not a full HCL implementation. Unusual formatting, variables in `source`, or blocks generated by Terragrunt or CDKTF may be missed.
- A root module is recognised by a `backend`, `cloud` or `provider` block, or an existing lock file. A root that configures providers only through Terragrunt is not recognised.
- `single-platform-lock` can fire on locks created through a provider mirror on purpose. Use `--fail-on high` if that is your setup.
- CI detection is line-based. An `init` command assembled from variables (`terraform init $FLAGS`) is reported as not read-only even if `$FLAGS` contains `-lockfile=readonly`.
- There is no built-in list of "bad" provider versions. None of the sources below names one, so the hold list is yours to fill.

## References

1. Start With Identity, "Hijacked HashiCorp bot accounts ran secret-stealing CI jobs and exposed release-signing credentials", 7 Dec 2026. https://startwithidentity.com/blog/2026-12-07-hijacked-hashicorp-bot-accounts-ran-secret-stealing-ci-jobs-and-exposed-release-signing-credentials/
2. Rescana, "HashiCorp CI breach puts release signing keys at risk: pin Terraform providers now", 8 Dec 2026. https://www.rescana.com/post/hashicorp-ci-breach-puts-release-signing-keys-at-risk-pin-terraform-providers-now
3. Scalr, "HashiCorp breach HCSEC-2026-64: HCP Terraform suspended", updated 23 Dec 2026. https://scalr.com/learning-center/hashicorp-ci-breach-what-terraform-users-should-do
4. HashiCorp, Terraform documentation, "Dependency Lock File". https://developer.hashicorp.com/terraform/language/files/dependency-lock
