# oidc-trust-audit

Finds CI-to-cloud OIDC trust that lets in more pipelines than you meant, and the backdoor trust that the November 2026 "wfx" campaign left behind. It reads AWS IAM role trust policies and Azure (Entra ID) federated identity credentials.

## The gap

Pipelines on GitHub Actions and GitLab CI get short-lived cloud credentials through OIDC: the cloud trusts a token if its subject claim matches what the role or app registration allows. The subject condition is the only thing that decides *which* pipelines get in.

- **The wfx campaign used that trust.** It started on 10 November 2026 and used stolen GitHub accounts to push a secret stealer into repositories. SafeDep found malicious commits in 8,093 of them. The script minted GitHub OIDC tokens and exchanged them for AWS, Azure and GCP sessions. To keep access, it rewrote AWS role trust to `{"AWS": "*"}` and added Azure federated credentials named `wfx-ci-<n>`. The CSA note advises removing those, scoping OIDC trust to specific repositories, branches and environments, and alerting on trust changes [1].
- **One wildcard is enough.** A trust policy with `repo:my-org/*` lets *any* repository in the organisation assume the deploy role, including one an attacker creates with a stolen account [2]. With no `sub` condition at all, any GitHub Actions workflow anywhere can assume it [3].
- **Subjects changed format this year.** Since 15 July 2026, GitHub gives new, renamed and transferred repositories subjects with numeric IDs (`repo:owner@ID/repo@ID:...`). The IDs are never reused, so a re-registered name cannot match [4][5]. The AWS article advises pinning the numeric owner ID rather than putting a wildcard in its place [4].

Rotating secrets after a CI compromise does not remove trust that was added to the cloud side, and fixing a wide trust policy does not remove roles that were already created through it [1][2]. This tool checks the cloud side.

## What it does

It reads JSON exports, so it needs no cloud credentials and makes no network calls.

| Rule | Meaning | Severity |
|---|---|---|
| `wildcard-principal` | `"Principal": "*"` or `{"AWS": "*"}` (medium if narrowed by `aws:PrincipalOrgID` and similar keys) | critical |
| `wfx-credential` | Azure federated credential named `wfx-ci-...` | critical |
| `no-sub` | GitHub or GitLab trust with no subject condition | critical |
| `sub-any-owner` | wildcard in the owner or group: any account on the platform | critical |
| `sub-any-repo` | `repo:org/*`, `project_path:group/*`, or only `namespace_id` pinned | high |
| `repo-not-allowed` | trusts a repository that is not in `--allow-repo` | high |
| `not-principal` | `Allow` with `NotPrincipal` | high |
| `sub-any-ref` | any branch, tag, environment or pull request of the repository | medium |
| `pull-request-trust` | pull request workflows get the role, before any review | medium |
| `flex-no-id` | Azure flexible credential that does not pin `repository_id` or `repository_owner_id` [5] | medium |
| `cross-project-mr` | GitLab `job_project_*` subject [7] | medium |
| `unknown-issuer` | OIDC issuer that is not GitHub or GitLab and not in `--allow-issuer` | medium |
| `literal-wildcard` | `*` under `StringEquals` or in a plain Azure credential, where it is literal, so the trust never matches [6][7] | low |
| `mutable-owner` | GitHub subject without numeric IDs [4][5] | low |
| `no-aud`, `aud-nonstandard` | no audience condition, or an Azure audience other than `api://AzureADTokenExchange` [6] | low |

AWS conditions count only under `StringEquals`, `StringEqualsIgnoreCase` and `StringLike` (with `ForAnyValue:`/`ForAllValues:` and `IfExists`). A `StringNotLike` condition does not scope anything. For GitLab, a pinned `project_id` counts as scoped [7]. SAML and Cognito providers are skipped.

## Install

Python 3.10 or newer, no other packages.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/008-oidc-trust-audit
python3 oidc_trust_audit.py --help
```

## Usage

Export what you want to check:

```bash
aws iam get-account-authorization-details --filter Role > aws-roles.json
az ad app federated-credential list --id "$APP_ID" > azure-creds.json
```

`aws iam get-role`, `aws iam list-roles`, a plain trust policy document and a Graph `{"value": [...]}` response work too. Then:

```bash
python3 oidc_trust_audit.py tests/fixtures/aws-risky.json tests/fixtures/azure-risky.json \
  --allow-repo acme/payments --allow-repo acme/web --fail-on high
```

Sample output (shortened):

```text
CRITICAL no-sub             ci-any-github statement 1  [tests/fixtures/aws-risky.json]
         token.actions.githubusercontent.com
         no subject condition: any pipeline that can get a token from this issuer can assume the role
CRITICAL wildcard-principal deploy-backdoored statement 2  [tests/fixtures/aws-risky.json]
         *
         any AWS account can assume this role; the wfx campaign set {"AWS": "*"} as persistence
CRITICAL wfx-credential     federated credential wfx-ci-3  [tests/fixtures/azure-risky.json]
         repo:evil-user/loot:ref:refs/heads/main
         name matches the wfx-ci-<n> credentials the wfx campaign added as persistence
HIGH     sub-any-repo       ci-org-wide statement 1  [tests/fixtures/aws-risky.json]
         repo:acme/*
         any repository under 'acme' gets this role, including a new or forgotten one
HIGH     repo-not-allowed   federated credential wfx-ci-3  [tests/fixtures/azure-risky.json]
         repo:evil-user/loot:ref:refs/heads/main
         trusts evil-user/loot, which is not in --allow-repo
MEDIUM   pull-request-trust federated credential pr-builds  [tests/fixtures/azure-risky.json]
         repo:acme@1001/payments@2002:pull-request
         pull request workflows get this role before any review or branch protection
LOW      literal-wildcard   ci-literal statement 1  [tests/fixtures/aws-risky.json]
         repo:acme@1001/web@2003:*
         '*' is literal here, so this trust never matches; use StringLike, or a flexible credential in Azure
...
12 trust document(s), 17 finding(s), 8 at or above high
```

`--allow-repo` is the most useful option: list the repositories (or GitLab `group/project`) that should reach the cloud, and any other one is reported, whatever its credential is called. Numeric IDs are ignored when comparing.

Other options: `--allow-issuer HOST` for your own issuers, such as an EKS cluster; `--ignore RULE`; `--json`; `--fail-on low|medium|high|critical`.

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` error. A file that is not a supported export is an error, not a clean result.

## CI usage

Run it on a schedule with read-only credentials, so trust added outside your infrastructure code is caught too.

**GitLab CI**, in a scheduled job that already has AWS credentials for a role with read-only IAM access:

```yaml
oidc-trust-audit:
  stage: test
  image: python:3.13
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
  script:
    - pip install awscli
    - aws iam get-account-authorization-details --filter Role > aws-roles.json
    - python3 tools/oidc_trust_audit.py aws-roles.json --allow-repo acme/payments --allow-repo acme/infra
```

**GitHub Actions**, for Azure:

```yaml
name: oidc-trust-audit
on:
  schedule:
    - cron: "17 5 * * *"
permissions:
  contents: read
  id-token: write
jobs:
  audit:
    runs-on: ubuntu-latest
    environment: audit
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      - uses: azure/login@v2 # pin to a full commit SHA you have reviewed
        with:
          client-id: ${{ vars.AUDIT_CLIENT_ID }}
          tenant-id: ${{ vars.TENANT_ID }}
          allow-no-subscriptions: true
      - run: az ad app federated-credential list --id "${{ vars.DEPLOY_APP_ID }}" > creds.json
      - run: python3 tools/oidc_trust_audit.py creds.json --allow-repo acme/payments
```

The audit identity needs only read access.

## Limitations

- It checks trust policies, not permissions. A role with tight trust can still be too powerful, and one created by an attacker trusts their own account, which shows up only as `wildcard-principal` if it uses `*` [2].
- `wfx-credential` matches only the name reported in [1]. A renamed backdoor is caught by `--allow-repo`, not by name.
- It does not know which branches are protected, so `sub-any-ref` cannot tell a safe environment from an open one. Prefer `environment:` subjects with required reviewers.
- AWS conditions are read per key. Unusual combinations, such as both `StringEquals` and `StringLike` on the same key, are judged value by value.
- GCP workload identity pools, Kubernetes service account federation, Terraform and CloudFormation sources are not read.
- GitLab issuers are recognised by a host name containing `gitlab`. Name other self-managed hosts with `--allow-issuer`, and note that subject checks then use generic rules.

## If you find something

- `wildcard-principal`, `wfx-credential`: treat as an incident. Remove the trust, check CloudTrail for `AssumeRole*` sessions named `wfx-*` followed by `CreateAccessKey` or `UpdateAssumeRolePolicy`, and look for new roles and keys [1].
- `no-sub`, `sub-any-owner`, `sub-any-repo`: replace with an exact subject under `StringEquals`, using the numeric IDs. Check the real subject first in CloudTrail or with `gh api /repos/OWNER/REPO/actions/oidc/customization/sub` [4].
- `literal-wildcard`: Azure needs one credential per subject, up to 20 per app, or a flexible credential [6].

## Tests

```bash
python3 -m pytest -q
```

`tests/make_fixtures.py` regenerates the fixtures. All accounts, organisations and IDs in them are made up.

## References

1. Cloud Security Alliance, [The wfx Campaign: Hijacked GitHub Accounts Harvest CI Secrets](https://labs.cloudsecurityalliance.org/research/csa-research-note-wfx-github-ci-secret-stealer-20261112-csa/), 12 November 2026
2. AWS Builder Center, [Scoped or Spoofed: What a Missing OIDC Condition Really Costs You in AWS](https://builder.aws.com/content/3Lv41qDVwoDbvPPuEwvuvAwmguL/scoped-or-spoofed-what-a-missing-oidc-condition-really-costs-you-in-aws), 10 November 2026
3. Datadog Security Labs, [IAM role can be assumed by any GitHub Action](https://securitylabs.datadoghq.com/cloud-security-atlas/vulnerabilities/iam-role-can-be-assumed-by-any-github-action)
4. AWS Builder Center, [GitHub OIDC Changes That Can Break AWS Deployments](https://builder.aws.com/content/3Gkby3FG8juxMqEXkwPzk5hsPz3/when-git-hubs-oidc-subject-claim-format-change-breaks-aws-deployment-pipelines), 20 July 2026
5. Microsoft Learn, [Migrate GitHub Actions federated credentials to immutable subjects](https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-github-immutable-subjects)
6. Microsoft Learn, [Configure an app to trust an external identity provider](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-create-trust)
7. GitLab, [Connect to cloud services](https://docs.gitlab.com/ci/cloud_services/) and [Configure OpenID Connect in AWS](https://docs.gitlab.com/ci/cloud_services/aws/)
