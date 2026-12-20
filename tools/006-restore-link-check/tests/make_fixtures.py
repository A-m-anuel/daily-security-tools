"""Build the synthetic fixtures. The marked names point at a made-up path."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

import zstandard

FIXTURES = Path(__file__).parent / "fixtures"
MARKED = "/opt/x]:/example/not-a-real-path"

Entry = tuple[str, str]  # (name, "dir" | "file:<content>" | "link:<target>" | "hard:<target>")


def make_tar(entries: list[Entry]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, what in entries:
            info = tarfile.TarInfo(name)
            kind, _, value = what.partition(":")
            data = value.encode() if kind == "file" else b""
            info.size = len(data)
            info.type = {"dir": tarfile.DIRTYPE, "link": tarfile.SYMTYPE,
                         "hard": tarfile.LNKTYPE}.get(kind, tarfile.REGTYPE)
            info.linkname = value if kind in ("link", "hard") else ""
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def bundle(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def docker_archive(layers: list[bytes], volumes: list[str] | None = None) -> bytes:
    names = [f"layer{i}.tar" for i in range(len(layers))]
    config = {"config": {"Volumes": {v: {} for v in volumes or []}}}
    manifest = [{"Config": "config.json", "RepoTags": ["example/app:1"], "Layers": names}]
    return bundle({"manifest.json": json.dumps(manifest).encode(),
                   "config.json": json.dumps(config).encode(), **dict(zip(names, layers))})


def oci_archive(platforms: dict[str, list[bytes]], absent: tuple[str, ...] = ()) -> bytes:
    files: dict[str, bytes] = {}

    def blob(data: bytes) -> dict[str, str]:
        digest = hashlib.sha256(data).hexdigest()
        files[f"blobs/sha256/{digest}"] = data
        return {"digest": f"sha256:{digest}"}

    manifests = []
    for arch, layers in platforms.items():
        manifest = {"config": blob(b"{}"), "layers": [blob(layer) for layer in layers]}
        manifests.append({**blob(json.dumps(manifest).encode()),
                          "platform": {"os": "linux", "architecture": arch}})
    for arch in absent:
        manifests.append({"digest": "sha256:" + "0" * 64,
                          "platform": {"os": "linux", "architecture": arch}})
    files["index.json"] = json.dumps({"manifests": manifests}).encode()
    return bundle(files)


def checkpoint_archive(diff: list[Entry] | None, mounts: list[str],
                       deleted: list[str] | None = None) -> bytes:
    spec = {"mounts": [{"destination": "/proc", "type": "proc"}]
            + [{"destination": m, "type": "bind", "options": ["rbind"]} for m in mounts]}
    files = {"spec.dump": json.dumps(spec).encode(),
             "config.dump": json.dumps({"rootfsImageName": "example/app:1"}).encode()}
    if diff is not None:
        files["rootfs-diff.tar"] = make_tar(diff)
    if deleted:
        files["deleted.files"] = json.dumps(deleted).encode()
    return bundle(files)


CLEAN_BASE: list[Entry] = [
    ("etc", "dir"), ("etc/hosts", "file:"), ("usr/lib", "dir"), ("lib", "link:usr/lib"),
    ("usr/bin/[", "file:"), ("usr/bin/test", "link:["), ("var/run", "link:/run"),
    ("etc/app[prod]", "dir"), ("data", "dir"),
]


def build() -> dict[str, bytes]:
    base = make_tar(CLEAN_BASE)
    return {
        "clean_image.tar": docker_archive([base], ["/data"]),
        "linked_volume.tar": docker_archive(
            [base, make_tar([(".wh.data", "file:"), ("data", "link:/srv/data"),
                             ("srv/data", f"link:{MARKED}")])], ["/data"]),
        "multi_arch_oci.tar": oci_archive({
            "amd64": [gzip.compress(base, mtime=0)],
            "arm64": [zstandard.compress(base),
                      zstandard.compress(make_tar([("srv/cache", f"link:..{MARKED}")]))]}),
        "checkpoint_runtime_link.tar.zst": zstandard.compress(checkpoint_archive(
            [("var/cache/app", f"link:{MARKED}")], ["/etc/hosts", "/var/cache/app/tmp"])),
    }


if __name__ == "__main__":
    FIXTURES.mkdir(exist_ok=True)
    for filename, content in build().items():
        (FIXTURES / filename).write_bytes(content)
