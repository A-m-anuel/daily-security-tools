# galaxy-pull-audit

Finds the Ansible collections and roles you pulled from galaxy.ansible.com during the December 2026 breach window and checks them offline. It re-hashes every installed file against the collection's own `FILES.json`, flags files that `FILES.json` does not list, can compare a collection with a checkout of the publisher's git tag, flags the attacker's reported upload names, and reports `requirements.yml` entries that only ask Galaxy for "a version".

## The gap

According to Lava's write-up, an attacker uploaded a series of probe collections to Ansible Galaxy on 7 December 2026 and got code execution on Galaxy's collection import workers. Galaxy runs `ansible-doc` on uploaded content, and that path was enabled by default. From the workers the attacker reached Galaxy's secrets and database, including Galaxy API tokens and GitHub OAuth tokens of linked accounts. Lava reported the intrusion to Red Hat on 26 December, and Galaxy went offline the same day. On 27 December a galaxy_ng commit set `run_ansible_doc = False` in the importer configuration [1][2][3].

As of 29 December no collection from a known publisher had been reported as malicious, but nobody has given an all-clear. StepSecurity reviewed 1,026 versions across 318 collections published from 7 to 26 December and found no malicious change. Nine replacement archives could not be recovered, and many versions could only be compared against earlier releases, not against a git tag [2][4]. Red Hat has not said whether any collection was modified or whether any stolen token was used [2].

The usual checks do not answer the question:

- `ansible-galaxy collection verify` compares an installed collection with what the Galaxy server serves now. That is the system that was compromised [1].
- `ansible-galaxy collection verify --offline` and the `FILES.json` hashes only prove that the files match the archive. A tampered archive can carry a consistent file list. The useful offline comparison is against the publisher's git tag [1].
- Community collections are installed without signatures (`signatures: []` in `GALAXY.yml`), so there is nothing else to check [2].
- A version pin in `requirements.yml` "asks for a number, not for specific content" [1]. Roles are worse, because Galaxy tells `ansible-galaxy` which repository to fetch.

The guidance is to find what was downloaded from 7 to 26 December, including through CI, mirrors and execution-environment images, and compare it with the publisher's git tag [1][2][4]. Doing that by hand across many hosts and images is slow. This tool does the finding and the comparing.

## What it does

It reads files only. It never runs Ansible, never contacts Galaxy and never sends anything over the network.

| Rule | Severity | What it means |
|---|---|---|
| `attacker-upload` | high | An installed collection is named `exfilpoc` or `exfilprobe`, `exfilprobe2` … (the names reported for the attacker's uploads) |
| `file-hash-mismatch` | high | An installed file no longer matches its `FILES.json` checksum |
| `manifest-mismatch` | high | `FILES.json` does not match the checksum recorded in `MANIFEST.json` |
| `unlisted-file` | high / medium | A file is present that `FILES.json` does not list. High for code (`.py`, `.ps1`, `.sh`, executables), medium for other files |
| `differs-from-reference` | high / medium | With `--reference`, a file differs from or is missing in the git-tag checkout (`MANIFEST.json`, `FILES.json`, `galaxy.yml`, `.git`, `.github` are ignored) |
| `pulled-in-window` | medium | A collection was installed from galaxy.ansible.com (or from an unknown server) inside the window |
| `role-pulled-in-window` | medium | A role's `meta/.galaxy_install_info` install date is inside the window |
| `missing-file` | medium | A file listed in `FILES.json` is missing |
| `req-unpinned` | medium | A Galaxy collection in a requirements file has no version |
| `req-role-unpinned` | medium | A Galaxy role in a requirements file has no version |
| `req-version-range` | low | A Galaxy collection uses a range such as `>=1.0.0,<2.0.0` |
| `req-mutable-git-ref` | low | A git collection or role follows a branch or tag instead of a full commit SHA |
| `unverifiable` | low | No readable `MANIFEST.json` or `FILES.json` |
| `req-version-only` | info | Pinned by exact version number only. Use `type: git` with a commit SHA to pin content |
| `unsigned` | info | Installed with no signatures |

The install time for a collection is the modification time of the `GALAXY.yml` that `ansible-galaxy` writes into `ansible_collections/<ns>.<name>-<version>.info/`. Without it, the time of `MANIFEST.json` is used. For roles, the `install_date` in `meta/.galaxy_install_info` is used. The default window is 2026-12-07 up to, but not including, 2026-12-27.

## Install

Python 3.9 or later and PyYAML.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/015-galaxy-pull-audit
python3 -m pip install -r requirements.txt
python3 galaxy_pull_audit.py --help
```

## Usage

```bash
python3 galaxy_pull_audit.py [paths ...] [--since YYYY-MM-DD] [--until YYYY-MM-DD] [--server NAME]
                             [--reference NS.NAME=DIR ...] [--fail-on {info,low,medium,high}] [--inventory] [--json]
```

Scan the usual collection paths on a host or inside an EE image:

```bash
python3 galaxy_pull_audit.py ~/.ansible /usr/share/ansible .
```

Compare a collection with the publisher's git tag:

```bash
git clone --depth 1 --branch 14.1.0 https://github.com/ansible-collections/community.general.git /tmp/ref-cg
python3 galaxy_pull_audit.py ~/.ansible --reference community.general=/tmp/ref-cg
```

Output from the `tests/fixtures/site` sample project (synthetic collections and roles):

```text
$ python3 galaxy_pull_audit.py . --reference example.netkit=reference/netkit-2.3.1
[HIGH] attacker-upload: collections/ansible_collections/lab/exfilprobe2
    lab.exfilprobe2 matches a collection name the attacker uploaded to Galaxy on 7 December 2026; remove it and treat the host as exposed
[HIGH] file-hash-mismatch: collections/ansible_collections/example/cloudkit/plugins/module_utils/client.py
    example.cloudkit: plugins/module_utils/client.py does not match its FILES.json checksum; it changed after the build
[HIGH] unlisted-file: collections/ansible_collections/example/cloudkit/plugins/action/helper.py
    example.cloudkit: plugins/action/helper.py is not in FILES.json; it is code that Ansible may load
[MEDIUM] req-role-unpinned: requirements.yml
    role acme.webserver comes from Galaxy with no version; Galaxy picks the repository and ref
[MEDIUM] req-unpinned: requirements.yml
    collection example.cloudkit has no version, so every install takes whatever Galaxy serves
[MEDIUM] role-pulled-in-window: roles/acme.webserver
    role acme.webserver v1.4.0 was installed 2026-12-14, inside the breach window 2026-12-07 to 2026-12-26; Galaxy tells ansible-galaxy which repository to fetch, so compare it with the expected upstream commit
[LOW] req-mutable-git-ref: requirements.yml
    collection https://git.example.invalid/acme/storekit.git follows git ref 'main'; pin a full commit SHA
...
3 collection(s) checked; 3 high, 3 medium, 3 low, 4 info
```

JSON output, here with collections installed inside the window:

```text
$ python3 galaxy_pull_audit.py collections --json --fail-on high
{
  "window": {"since": "2026-12-07", "until": "2026-12-27"},
  "findings": [
    {
      "rule": "pulled-in-window",
      "severity": "medium",
      "path": "ansible_collections/example/cloudkit",
      "message": "example.cloudkit 5.0.2 was installed 2026-12-14 from https://galaxy.ansible.com/api/, inside the breach window 2026-12-07 to 2026-12-26; compare it with the publisher's git tag (--reference)"
    },
    ...
  ]
}
```

Add `--inventory` to list every collection with its version and source server. Exit codes: `0` no findings at or above `--fail-on` (default `medium`), `1` findings, `2` usage error.

Pinning content instead of a number, in `requirements.yml`:

```yaml
collections:
  - name: https://github.com/ansible-collections/community.general.git
    type: git
    version: <full commit SHA of the reviewed tag>
```

## CI usage

GitLab CI, as a gate for playbook repositories and EE image builds:

```yaml
galaxy-pull-audit:
  stage: test
  image: python:3.13
  script:
    - git clone --depth 1 https://github.com/A-m-anuel/daily-security-tools /tmp/dst
    - pip install -r /tmp/dst/tools/015-galaxy-pull-audit/requirements.txt
    - python3 /tmp/dst/tools/015-galaxy-pull-audit/galaxy_pull_audit.py . --json > galaxy-pull-audit.json
  artifacts:
    when: always
    paths: [galaxy-pull-audit.json]
```

Scan an execution-environment image you already built:

```bash
docker run --rm -v "$PWD/tools/015-galaxy-pull-audit:/audit:ro" my-ee:latest \
  sh -c 'pip install -q pyyaml && python3 /audit/galaxy_pull_audit.py /usr/share/ansible /home --fail-on high'
```

GitHub Actions:

```yaml
- uses: actions/checkout@v4
- run: git clone --depth 1 https://github.com/A-m-anuel/daily-security-tools /tmp/dst
- run: pip install -r /tmp/dst/tools/015-galaxy-pull-audit/requirements.txt
- run: python3 /tmp/dst/tools/015-galaxy-pull-audit/galaxy_pull_audit.py .
```

Pin the clone to a commit you have reviewed.

## Limitations

- A clean `FILES.json` check does not prove a collection is good. An archive tampered with on the server carries a matching `FILES.json`. Only `--reference` against the publisher's git tag tests content, and only for the collections you pass.
- Install times come from file timestamps. Copying, restoring backups, building images or `touch` can change them, so a collection can be missed or flagged wrongly. Use `--since` and `--until` to widen the window if your images were rebuilt later from a cache.
- A role's `install_date` is written in the local time of the machine that installed it, and is read as UTC.
- The attacker names are the ones reported publicly. No malicious collection from a real publisher has been named, so there is no list of bad versions to match.
- It does not check Galaxy API tokens or GitHub OAuth authorizations. Revoke the "Ansible Galaxy" OAuth app under GitHub Settings > Applications > Authorized OAuth Apps and rotate Galaxy publishing tokens yourself [1][2].
- Requirements parsing covers the common forms (`collections:`/`roles:` and the old role list). Collections that point to local paths, URLs or tarballs are not checked.

## References

1. Stéphane Robert, "Ansible Galaxy breach: what we know and how to check your collections", 28 Dec 2026, updated 29 Dec 2026. https://www.stephane-robert.info/en/post/ansible-galaxy-compromised/
2. "Ansible Galaxy Compromise: What Happened and How to Check Your Collections", jdneer.com, 29 Dec 2026. https://jdneer.com/blog/ansible-galaxy-compromise-what-happened-and-how-to-check-your-collections
3. Aviatrix Threat Research Center, "Ansible Galaxy Breach 2026: GitHub OAuth Token Theft via Supply-Chain Attack", 29 Dec 2026. https://aviatrix.ai/threat-research-center/hackers-breached-ansible-galaxy-planted-code-github-oauth-tokens-2026/
4. Brandefense, "Ansible Community Galaxy Outage: Breach Update", 28 Dec 2026, updated 29 Dec 2026. https://brandefense.io/security-news/ansible-community-galaxy-outage/
