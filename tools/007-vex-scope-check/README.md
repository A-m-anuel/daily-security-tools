# vex-scope-check

Finds OpenVEX statements that hide real vulnerabilities by covering too much, and statements that have no effect because they match nothing.

## The gap

A VEX statement tells a scanner "this CVE is fixed" or "we are not affected", and the scanner drops the finding. Which findings it drops depends on how the package URL (purl) in the statement matches the purls in the SBOM. A small mistake there is silent: the scan simply looks cleaner.

A test published by QCRI on 15 November 2026 used one PyYAML vulnerability, eight images, and Syft, Trivy and Grype [1]:

- **Without VEX, 11 of 32 verdicts were wrong. With VEX, 7 still were.**
- **A product without a version matched every version.** Such a statement hid the real finding in the vulnerable image.
- **A version must match exactly.** `5.3.1` did not match `5.3.1+acme1`.
- **A qualifier that is only in the statement blocks the match.** One added by Syft worked with a Syft SBOM and not with a Trivy SBOM.
- **Scanners use different IDs.** Grype reported the finding under its GHSA ID and Trivy under the CVE.

Trivy's documentation describes the same rules for versions and qualifiers [2]. A separate study of Java applications also found a VEX statement for one library hiding a vulnerability in applications where the code was reachable [3].

The QCRI authors advise never using the upstream version or no version for a backported fix, and testing that a real finding survives your VEX file [1]. This tool turns that advice into a CI check.

## What it does

It reads OpenVEX documents, applies the published matching rules, and compares them with your CycloneDX SBOMs. Only `fixed` and `not_affected` statements are checked, because only those hide findings.

| Finding | Meaning | Severity |
|---|---|---|
| `hides-known` | hides a finding you marked with `--keep` as real | critical |
| `no-version` | the vulnerable package has no version, so all versions are hidden | high |
| `no-effect` | the package is in the SBOM, but the version or a qualifier differs | medium |
| `no-purl`, `no-product` | nothing a purl-based scanner can match | medium |
| `all-releases` | the product around a subcomponent has no version | low |
| `one-id` | only a CVE or only a GHSA ID, for a language package | low |
| `not-in-sbom` | the package is in none of the SBOMs | low |

## Install

Python 3.10 or newer, no other packages. The tool makes no network connections.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/007-vex-scope-check
python3 vex_scope_check.py --help
```

## Usage

```bash
python3 vex_scope_check.py tests/fixtures/bad.openvex.json \
  --sbom tests/fixtures/app.cdx.json \
  --sbom tests/fixtures/vulnerable.cdx.json \
  --keep CVE-2020-14343=pkg:pypi/pyyaml@5.3.1
```

Sample output:

```text
CRITICAL hides-known CVE-2020-14343  [tests/fixtures/bad.openvex.json, statement 1]
         pkg:pypi/pyyaml
         hides CVE-2020-14343 in pkg:pypi/pyyaml@5.3.1, which you marked as really affected
CRITICAL hides-known CVE-2020-14343  [tests/fixtures/bad.openvex.json, statement 2]
         pkg:pypi/pyyaml@5.3.1
         hides CVE-2020-14343 in pkg:pypi/pyyaml@5.3.1, which you marked as really affected
HIGH     no-version  CVE-2020-14343  [tests/fixtures/bad.openvex.json, statement 1]
         pkg:pypi/pyyaml
         no version: versions from before the fix are hidden too
         - pkg:pypi/PyYAML@5.3.1%2Bacme1
         - pkg:pypi/pyyaml@5.3
MEDIUM   no-effect   CVE-2020-14343  [tests/fixtures/bad.openvex.json, statement 2]
         pkg:pypi/pyyaml@5.3.1
         version 5.3.1 is not in the SBOM, which has 5.3, 5.3.1+acme1
         - pkg:pypi/PyYAML@5.3.1%2Bacme1
         - pkg:pypi/pyyaml@5.3
MEDIUM   no-effect   CVE-2020-14343  [tests/fixtures/bad.openvex.json, statement 3]
         pkg:deb/ubuntu/python3-yaml@5.3.1-1ubuntu0.1?upstream=pyyaml
         qualifier not on the component or different: upstream
         - pkg:deb/ubuntu/python3-yaml@5.3.1-1ubuntu0.1?arch=amd64
3 statement(s), 2 SBOM(s), 5 finding(s)
```

`--keep` is the most useful option. Name a version that is really vulnerable, usually the upstream release you backported a fix to. The check fails if any statement would hide it.

`--sbom` can be repeated. Add the SBOMs of all products that share the VEX file, and make them with the generator you use in production, because generators write different purls.

Other options: `--json`, `--fail-on low`.

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` error. A file that is not OpenVEX or CycloneDX JSON is an error, not a clean result.

## CI usage

Both examples expect the script under `tools/` and your VEX file at `vex/app.openvex.json`.

**GitLab CI**, with an earlier `sbom` job that saves `sbom.cdx.json` as an artifact:

```yaml
vex-scope-check:
  stage: test
  image: python:3.13
  needs:
    - job: sbom
      artifacts: true
  script:
    - python3 tools/vex_scope_check.py vex/app.openvex.json --sbom sbom.cdx.json
```

**GitHub Actions**, for a repository that keeps its SBOM next to the VEX file:

```yaml
name: vex-scope-check
on: [pull_request]
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      - run: python3 tools/vex_scope_check.py vex/app.openvex.json --sbom vex/sbom.cdx.json
```

## Limitations

- It checks the reach of a statement, not whether the statement is true. A package can carry a fixed version number and still contain the vulnerable code [1].
- The matching rules come from the published descriptions [1][2]. I did not run Trivy or Grype against the fixtures, and scanners can differ from each other and between versions.
- For a statement with subcomponents, the tool checks that the product and the subcomponent are in the same SBOM. It does not follow the dependency graph, and some scanners match only one of the two [3].
- Later statements can override earlier ones. Each statement is judged on its own here, so an outdated one is still reported.
- `vexctl filter` ignores the product completely [4], so a correct scope does not help there. Pass the VEX file to the scanner with `--vex` instead [1].
- `one-id` cannot know whether the other ID exists.
- Input is OpenVEX JSON, in the current layout and the older one with plain strings [5][6], and CycloneDX JSON. CSAF, CycloneDX VEX, SPDX and signed attestations are not supported.
- purl subpaths are ignored, and names are normalised only for PyPI, deb, GitHub and Bitbucket.

## If you find something

- `hides-known` or `no-version`: add the exact version. For a backport, give your build its own version, such as `5.3.1+acme1`, and use that in the statement [1]. Then scan again and review what reappears.
- `no-effect`: copy the purl from the SBOM and leave out qualifiers that other SBOM generators do not write.
- `one-id`: put the CVE in `name` and the GHSA ID in `aliases`.

## Tests

```bash
python3 -m pytest -q
```

`tests/make_fixtures.py` regenerates the fixtures. The CVE and GHSA ID are real, the products and SBOMs are synthetic.

## References

1. QCRI, [How the SBOM Decides What VEX Can Fix](https://cs.qcri.org/blogs/how-the-sbom-decides-what-vex-can-fix/)
2. Trivy, [VEX documentation, v0.53](https://trivy.dev/docs/v0.53/supply-chain/vex/)
3. Rasheed et al., [Hidden Dependencies and Component Variants in SBOM-Based Software Composition Analysis](https://arxiv.org/html/2604.21278v1)
4. OpenVEX, [vexctl issue 105: Product-based filtering](https://github.com/openvex/vexctl/issues/105)
5. OpenVEX, [specification, early version](https://github.com/openvex/spec/blob/07cfbe5c4c371c3567d8a798f06d4b1408901304/OPENVEX-SPEC.md)
6. OpenVEX, [OPEV-0014: product and subcomponent structure](https://github.com/openvex/community/blob/main/enhancements/opev-0014.md)
