# restore-link-check

Finds symlinks in container images and checkpoints that can make runc mount the wrong host directory when a container is restored (CVE-2026-119101).

## The gap

CVE-2026-119101 in runc was added to the CVE list on 4 December 2026, with a CVSS score of 7.9. A malicious image can get a host directory of its choice mounted, writable, into a container that is restored from a checkpoint. Red Hat calls it a complete container escape [1].

On restore, runc describes each bind mount to CRIU as `mnt[KEY]:VALUE`. The key is the mount's destination after following symlinks in the container's own filesystem. If a symlink leads to a name containing `]:`, CRIU splits the text in the wrong place [2][3].

Patching runc is the fix: 1.3.7, 1.4.4, 1.5.3 or 1.6.0-rc.2. Two things are left over:

- **Some hosts had no fix yet.** Runc 1.1 and 1.2 get no update. When [2] was checked on 20 November, Ubuntu 26.04 and Debian 13 still shipped affected versions. Red Hat's advice until a fix is available is to not restore checkpoints of untrusted images [1].
- **A version check says nothing about your images.** The sources I read explain how to check the host, not how to tell whether an image or a stored checkpoint contains such a link.

Only restoring is dangerous. Running a container or only creating a checkpoint does not trigger the flaw [1].

## What it does

It rebuilds the container's filesystem from the image layers, including deletions, and follows symlinks inside it. Nothing is unpacked to disk as files and nothing is executed.

| Finding | Meaning | Severity |
|---|---|---|
| `mount-key` | a bind mount destination leads to a path containing `]:` | critical |
| `split-link` | a symlink leads to such a path, and a mount at or below it would be affected | high |
| `split-name` | a file or directory has `]:` in its name | medium |

Destinations tested for `mount-key`:

- **Checkpoints:** the bind mounts recorded in the checkpoint.
- **Images:** the image's volumes, common engine and Kubernetes mounts such as `/etc/hosts`, and any `--mount` you add.

Symlinks are judged by where they finally lead, so a chain of harmless-looking links is found too.

## Install

Python 3.10 or newer and the `zstandard` package. The tool makes no network connections.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/006-restore-link-check
python3 -m pip install -r requirements.txt
python3 restore_link_check.py --help
```

## Usage

**An image:**

```bash
docker save example/app:1 -o app.tar
python3 restore_link_check.py app.tar
```

Sample output, from `tests/fixtures/linked_volume.tar`:

```text
CRITICAL mount-key  /data  [tests/fixtures/linked_volume.tar (example/app:1)]
         resolves to /opt/x]:/example/not-a-real-path
         a bind mount here gets a key that CRIU splits in the wrong place
HIGH     split-link /data  [tests/fixtures/linked_volume.tar (example/app:1)]
         resolves to /opt/x]:/example/not-a-real-path
         any bind mount at or below this link gets a split key
HIGH     split-link /srv/data  [tests/fixtures/linked_volume.tar (example/app:1)]
         resolves to /opt/x]:/example/not-a-real-path
         any bind mount at or below this link gets a split key
1 filesystem(s), 5 symlink(s) checked, 3 finding(s)
```

**A checkpoint, before you restore it.** Always add the image with `--base`. The archive holds only the files that changed while the container ran, and a link can be in either place:

```bash
podman container checkpoint --export checkpoint.tar.zst mycontainer
podman save example/app:1 -o app.tar
python3 restore_link_check.py --strict --base app.tar checkpoint.tar.zst
```

Without `--base` you get a warning, and `--strict` turns that into exit code 2.

**Other inputs:** OCI layouts (directory or tar, every platform in them), checkpoints packed as an image, and a root filesystem as a tar or directory. Plain, gzip and zstd data are supported.

Other options: `--json`, `--mount /data` (a mount you use in production), `--fail-on high`, `--max-unpacked-gib 20`.

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` error. Damaged or cut-off archives are an error, not a clean result.

## CI usage

Both examples expect the script under `tools/`.

**GitLab CI**, with an earlier `build` job that saves the image as the artifact `image.tar`:

```yaml
restore-link-check:
  stage: test
  image: python:3.13
  needs:
    - job: build
      artifacts: true
  script:
    - pip install 'zstandard>=0.22'
    - python3 tools/restore_link_check.py --strict image.tar
```

**GitHub Actions:**

```yaml
name: restore-link-check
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
      - run: docker build -t app:ci . && docker save app:ci -o image.tar
      - run: python3 -m pip install 'zstandard>=0.22'
      - run: python3 tools/restore_link_check.py --strict image.tar
```

## Limitations

- It does not replace the patch. It does not check the version of runc, crun or CRIU on your hosts.
- I could not open the runc advisory itself. The mechanism comes from articles and a downstream fix that describe it [2][3]. The rule here matches how [2] describes the fix: runc now refuses keys containing `]:`.
- A finding means the dangerous pattern is there, not that an attack would work. With default CRIU settings the host path must also end in the same name as an existing bind source [2].
- An image scan cannot see links created while the container runs. Check the checkpoint as well.
- Links inside volumes are not checked, because volume content is not part of the image.
- The list of common mounts is my own selection. Use `--mount` for the destinations you really use.
- Image digests and signatures are not verified.

## Checked against real data

On 20 December 2026 I built two small images with Docker 29.10.1 and scanned their `docker save` archives. The marked links were found, including one written through a symlinked parent directory, and the clean image had no findings. `/usr`, `/etc` and `/var/lib` of an Ubuntu machine also had no findings. I had no Podman or CRIU, so the checkpoint support is tested only with synthetic archives that follow the documented file names [4][5].

## If you find something

Do not restore the checkpoint or the image's containers. Find out which layer added the link and who built it, because `]:` in a path is very unusual. Update runc, and CRIU to 4.3.1 [2]. Where you do not need restore, remove CRIU from the hosts.

## Tests

```bash
python3 -m pytest -q
```

`tests/make_fixtures.py` regenerates the fixtures. They are synthetic and their links point at a path that does not exist.

## References

1. Red Hat, [CVE-2026-119101](https://access.redhat.com/security/cve/cve-2026-119101)
2. ComputingForGeeks, [runc CVE-2026-119101, containerd and Docker CVEs: Check and Patch](https://computingforgeeks.com/runc-cve-2026-119101-check-patch/)
3. circuit-containerd, [fix: the default runc, 1.5.2, has CVE-2026-119101](https://github.com/conn3xorg/circuit-containerd/pull/12)
4. checkpointctl, [package lib](https://beta.pkg.go.dev/github.com/checkpoint-restore/checkpointctl/lib) (file names in a checkpoint archive)
5. Podman, [podman container checkpoint](https://docs.podman.io/en/latest/markdown/podman-container-checkpoint.1.html)
