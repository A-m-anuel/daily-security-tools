# Daily Security Tools

Small, focused defensive security tools, one per day. Each one targets a current security gap, runs from the command line, ships with tests and can be used as a CI gate.

| No. | Tool | Gap addressed | Category | Date |
|---|---|---|---|---|
| 001 | [ci-log-decode](tools/001-ci-log-decode/) | Log masking misses secrets that are printed in encoded form | CI/CD and secrets | 2026-12-15 |
| 002 | [hidden-agent-text](tools/002-hidden-agent-text/) | Pages and files can carry instructions that only AI agents see | AI agent security | 2026-12-15 |
| 003 | [entra-eviction-check](tools/003-entra-eviction-check/) | Rogue Entra ID devices stay signed in after sessions are revoked | Identity and OAuth | 2026-12-16 |
| 004 | [gc-token-trace](tools/004-gc-token-trace/) | Patching the Kubernetes garbage collector flaw does not show whether its token was already stolen | Kubernetes and detection | 2026-12-17 |
| 005 | [p256-chain-check](tools/005-p256-chain-check/) | Chrome will reject certificate chains with a P-256 CA from March 2027, and the weak CA is often not in the files you hold | Certificates and PKI | 2026-12-19 |
| 006 | [restore-link-check](tools/006-restore-link-check/) | Symlinks in an image can redirect host mounts when a container is restored, and patch checks do not look at images | Container security | 2026-12-20 |
| 007 | [vex-scope-check](tools/007-vex-scope-check/) | A VEX statement with a loose package URL silently hides real vulnerabilities, and one that is too strict does nothing | SBOM and VEX | 2026-12-21 |
| 008 | [oidc-trust-audit](tools/008-oidc-trust-audit/) | CI pipelines reach the cloud through OIDC trust that admits any repository or branch, and the wfx campaign planted backdoor trust there | Cloud identity and CI/CD | 2026-12-22 |
| 009 | [pth-hook-audit](tools/009-pth-hook-audit/) | PyPI malware leaves `.pth` startup hooks that keep running after the package is removed, and checkers that start the infected Python run them too | Software supply chain | 2026-12-23 |
| 010 | [pwn-request-audit](tools/010-pwn-request-audit/) | GitHub now blocks `pull_request_target` by default, but `workflow_run` and `issue_comment` jobs still run fork code with secrets, as in the December 2026 Gemini CLI and Genesis attacks | CI/CD pipeline security | 2026-12-25 |
| 011 | [capz-identity-audit](tools/011-capz-identity-audit/) | Four December 2026 CAPZ flaws let tenants borrow Azure credentials through `AzureClusterIdentity` fields, and upgrading does not show which identities already do | Kubernetes and Azure identity | 2026-12-26 |
| 012 | [agent-skill-audit](tools/012-agent-skill-audit/) | About 10,000 fake skills.sh agent skills (LeaderboardCoup, December 2026) told agents to run hidden loaders on install, and delisting does not remove copies already on disk | AI agent supply chain | 2026-12-27 |
| 013 | [tf-lock-audit](tools/013-tf-lock-audit/) | After the December 2026 HashiCorp CI breach (HCSEC-2026-64) exposed release-signing credentials, the advice is to pin providers with lock files, but many repositories have no committed lock, run `init -upgrade` in CI or leave modules unpinned | Infrastructure as code supply chain | 2026-12-28 |
| 014 | [mt-exposure-check](tools/014-mt-exposure-check/) | Movable Type's exploited `mt-wizard.cgi` RCE (CVE-2026-125615) and the December 2026 Data API flaws are in CISA KEV, but upgrading does not find leftover setup scripts in other web roots or show whether they were already called | Web application exposure and log detection | 2026-12-29 |
| 015 | [galaxy-pull-audit](tools/015-galaxy-pull-audit/) | Attackers ran code on Ansible Galaxy's import workers from 7 to 26 December 2026, and `ansible-galaxy collection verify` checks collections against that same server, so nothing shows which installed collections and roles came from the window or whether they still match the publisher's code | Configuration management supply chain | 2026-12-30 |
| 016 | [npm-publish-audit](tools/016-npm-publish-audit/) | npm is ending direct publish for bypass-2FA tokens in early 2027, and the trusted publishing that replaces it fails on self-hosted runners, a missing `id-token: write` or OIDC audience, old Node or npm, or a `repository.url` that does not match | CI/CD and package publishing | 2026-12-31 |

## Usage

Every tool lives in its own folder with a README. Run its tests from that folder:

```bash
cd tools/001-ci-log-decode
python3 -m pytest -q
```

## License

[MIT](LICENSE)
