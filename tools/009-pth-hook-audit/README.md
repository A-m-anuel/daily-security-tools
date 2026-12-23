# pth-hook-audit

Finds Python startup hooks (`.pth` and, from Python 3.15, `.start` files) that run code no installed package put there, that were changed after install, or that match the December 2026 PyPI malware reports. It reads site-packages as plain files and never imports anything from them.

## The gap

Python reads every `.pth` file in a site-packages directory each time it starts, and runs each line that begins with `import`. The Python docs say these lines are "always run at Python startup (unless `-S` is given…), regardless of whether a particular module is actually going to be used" [4]. Malware on PyPI used this in December 2026:

- **DevGating (mailreader, confext, colook, basic-crypt).** The payload writes `py_abi2-log.pth` containing `import py_log2` into the user site directory. Island: "The .pth file belongs to no package and runs on every start" [1]. The colook/basic-crypt variant hides beside setuptools, using its real names `distutils-precedence.pth` and `_distutils_hack/` and adding `_distutils_hack/__base__.py` [1][2]. PyPI quarantined the packages, but Corgea notes "Quarantine doesn't clean up machines that are already infected" and "Removing the package is not enough" [2].
- **Garuda Labs wallet packages.** Version 1.0.1 of 14 packages added a one-line `<module>.pth` (for example `import eth_wallet_utils`), so the secret stealer "runs whenever Python runs" [3]. Corgea warns: "Don't start Python first" in an affected environment, because any command that starts that interpreter runs the stealer again [3].

So `pip uninstall` and `pip-audit` style checks miss the problem: the hook belongs to no package, or it belongs to a known package and was edited later. And a checker written in Python that starts the infected interpreter runs the hook itself. This tool looks at the files that actually run at startup, compares them with what the package manager recorded, and is meant to run under `python3 -I -S`, where `-S` stops `site` from processing `.pth` files [4].

Python 3.15 deprecates `import` lines in `.pth` files and adds `name.start` files with `pkg.mod:callable` entry points, which also run at startup [4]. Both are checked.

## What it does

For each site-packages directory it finds, it reads `*.dist-info/RECORD` (pip, uv and other wheel installers) and, when present, dpkg's `var/lib/dpkg/info/*.md5sums` (Debian and Ubuntu system Python). Then for every `.pth` and `.start` file:

| Rule | Meaning | Severity |
|---|---|---|
| `unowned-exec-hook` | A startup line that no installed package lists | high |
| `modified-exec-hook` | A startup line in a file whose hash differs from its package's install record | high |
| `unowned-hook-code` | A module or file that a startup line loads (including files planted inside a real package such as `_distutils_hack/__base__.py`) that no package lists | high |
| `modified-hook-code` | Same, but the file is listed and its hash has changed | high |
| `known-bad-pth`, `known-bad-module` | File or module names from the DevGating and Garuda Labs reports [1][2][3] | high |
| `suspicious-exec-hook` | A startup line uses `exec`, `eval`, `compile`, base64, compression, `marshal`, `pickle`, subprocess, networking, or is over 300 characters | medium |
| `hidden-pth` | A `.pth` or `.start` name starting with a dot. Current CPython skips these (checked in `Lib/site.py` of 3.11 and 3.13), older ones do not | medium |
| `unsafe-path-entry` | A path line that adds a directory under `/tmp`, `/var/tmp` or `/dev/shm` to `sys.path` | medium |
| `owned-exec-hook` | A startup hook that its package installed and that is unchanged (shown with `--show-info`) | info |

It follows CPython's parsing: only lines that start with exactly `import ` or `import<TAB>` run; an indented `  import x` is treated as a path. A UTF-8 BOM is stripped first, as Python does.

## Install

Python 3.10 or newer, no other packages.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/009-pth-hook-audit
python3 -I -S pth_hook_audit.py --help
```

Always start it with `-I -S`, ideally with a Python other than the one you are checking. Without `-S` it prints a warning, because the interpreter running the tool would itself have processed its own `.pth` files first.

## Usage

```bash
# A virtualenv, a project folder with several venvs, or a site-packages dir
python3 -I -S pth_hook_audit.py .venv
python3 -I -S pth_hook_audit.py ~/projects

# This machine: system, /usr/local, user site (~/.local) and the current interpreter
python3 -I -S pth_hook_audit.py --system

# A container image unpacked to disk, using the image's own dpkg database
mkdir rootfs && docker export "$(docker create my-image:tag)" | tar -x -C rootfs
python3 -I -S pth_hook_audit.py --os-root rootfs rootfs/usr

# JSON, and fail only on high
python3 -I -S pth_hook_audit.py .venv --json --fail-on high
```

Against the synthetic fixtures (`tests/fixtures/infected`):

```text
$ cd tests/fixtures && python3 -I -S ../../pth_hook_audit.py infected
Scanned 1 site directory(ies).
HIGH   unowned-hook-code      infected/lib/python3.12/site-packages/_distutils_hack/__base__.py
       loaded by distutils-precedence.pth line 1 but no installed package lists it
HIGH   modified-exec-hook     infected/lib/python3.12/site-packages/colorhelper.pth:1 [colorhelper-3.1]
       runs code at every Python start; content differs from the colorhelper-3.1 install record
HIGH   known-bad-module       infected/lib/python3.12/site-packages/eth_wallet_utils.pth:1
       hook imports 'eth_wallet_utils', reported as Garuda Labs wallet stealers
HIGH   known-bad-pth          infected/lib/python3.12/site-packages/py_abi2-log.pth
       file name reported in DevGating (mailreader/confext)
HIGH   unowned-exec-hook      infected/lib/python3.12/site-packages/py_abi2-log.pth:1
       runs code at every Python start and belongs to no installed package
HIGH   known-bad-module       infected/lib/python3.12/site-packages/py_abi2-log.pth:1
       hook imports 'py_log2', reported as DevGating (mailreader/confext)
HIGH   unowned-hook-code      infected/lib/python3.12/site-packages/py_log2/__cached__.py
       loaded by py_abi2-log.pth line 1 but no installed package lists it
HIGH   unowned-hook-code      infected/lib/python3.12/site-packages/py_log2/__init__.py
       loaded by py_abi2-log.pth line 1 but no installed package lists it
MEDIUM hidden-pth             infected/lib/python3.12/site-packages/.cache.pth
       hidden .pth file; patched Python releases skip it, older ones run it
MEDIUM unsafe-path-entry      infected/lib/python3.12/site-packages/.cache.pth:1
       adds /tmp/.pycache-shared to sys.path, where other users or tools can write
MEDIUM suspicious-exec-hook   infected/lib/python3.12/site-packages/colorhelper.pth:1 [colorhelper-3.1]
       startup line uses base64, exec
Summary: 8 high, 3 medium, 0 low, 0 info
$ echo $?
1
```

The clean fixture (setuptools' real hook and a pip editable install) exits 0 and shows two `owned-exec-hook` lines with `--show-info`.

One JSON finding:

```json
{
  "severity": "high",
  "rule": "known-bad-pth",
  "path": "/…/tests/fixtures/infected/lib/python3.12/site-packages/py_abi2-log.pth",
  "line": 0,
  "message": "file name reported in DevGating (mailreader/confext)",
  "owner": null
}
```

### Hooks you added on purpose

Images often add their own `.pth` files outside any package (a sitecustomize-style default, for example). On the build machine for this tool, `--system` found seven such files in `/usr/local/lib/python3.*/dist-packages`. Review them once and record them:

```bash
python3 -I -S pth_hook_audit.py --system --write-baseline pth-baseline.json
python3 -I -S pth_hook_audit.py --system --baseline pth-baseline.json
```

A baseline entry stores the rule, the path and the file's SHA-256, so the finding comes back as soon as the file changes.

Exit codes: `0` no finding at or above `--fail-on` (default `medium`), `1` findings, `2` bad input.

## CI usage

Check the environment your job just built, before anything runs in it. GitLab CI:

```yaml
pth-hook-audit:
  stage: test
  image: python:3.13-slim
  script:
    - python -m venv .venv
    - .venv/bin/pip install -r requirements.txt
    # Run the checker with -I -S so the venv's hooks never run
    - python3 -I -S tools/009-pth-hook-audit/pth_hook_audit.py .venv --fail-on high
    - python3 -I -S tools/009-pth-hook-audit/pth_hook_audit.py .venv --json > pth-hook-audit.json || true
  artifacts:
    when: always
    paths: [pth-hook-audit.json]
```

Container images, after the build (the image's dpkg database is used with `--os-root`):

```yaml
pth-hook-audit-image:
  stage: test
  image: docker:27
  services: [docker:27-dind]
  script:
    - apk add --no-cache python3
    - mkdir rootfs && docker export "$(docker create "$IMAGE")" | tar -x -C rootfs
    - python3 -I -S tools/009-pth-hook-audit/pth_hook_audit.py --os-root rootfs rootfs/usr
```

GitHub Actions:

```yaml
- name: Audit Python startup hooks
  run: |
    python -m venv .venv
    .venv/bin/pip install -r requirements.txt
    python3 -I -S tools/009-pth-hook-audit/pth_hook_audit.py .venv --fail-on high
```

## Limitations

- It compares files with the install records next to them. If malware also rewrites `RECORD`, the files look owned; `known-bad-*` and `suspicious-exec-hook` still apply. dpkg md5sums live outside site-packages and are harder to forge from a pip install.
- Only dpkg is read as a system package database. On RPM, Alpine or Homebrew Python, distro-installed hooks show as unowned: review them once and keep them in a baseline.
- `--system` uses common path patterns (Linux, macOS framework and Homebrew, Windows `%APPDATA%`). Conda environments, pyenv and others need their folder passed as a path.
- It follows modules a hook loads directly (`import x`, `__import__('x')`, `pkg.mod:callable`, and files named in quotes such as `sitedir + "/x.py"`). Code those modules import later is not followed.
- Known-bad names cover only the two December 2026 reports below. They are an extra signal, not the main check.
- `sitecustomize.py` and `usercustomize.py` also run at startup and are not checked.
- It does not look at running processes, caches or the network. Corgea's reports list other indicators to check [2][3].

## If you find something

Follow the reports' advice: do not start that interpreter again, delete the hook file or rebuild the whole venv or image, treat the host and every secret in that environment as exposed, and rotate them [2][3].

## Tests

```bash
python3 -m pytest -q
```

The fixtures are inert placeholder files built by `tests/make_fixtures.py`; a test checks that the committed fixtures match the generator. No test uses the network.

## References

1. Island, "DevGating: The PyPI Malware That Stays Silent Until It Finds a Developer", 2 December 2026. https://www.island.io/blog/devgating-the-pypi-malware-that-stays-silent-until-it-finds-a-developer
2. Corgea, "DevGating: PyPI malware that only unlocks beside requests", 5 December 2026. https://corgea.com/research/devgating-mailreader-confext-colook-basic-crypt-pypi-pth-malware-december-2026
3. Corgea, "Garuda Labs: 14 PyPI wallet packages steal developer secrets", 18 December 2026. https://corgea.com/research/garuda-labs-pypi-crypto-wallet-pth-stealers-december-2026
4. Python documentation, "site — Site-specific configuration hook" (3.15). https://docs.python.org/3/library/site.html
