#!/usr/bin/env python3
"""Find symlinks in container images and checkpoints that can redirect a
mount when the container is restored (CVE-2026-119101 in runc).

On restore, runc describes each bind mount to CRIU as "mnt[KEY]:VALUE". KEY is
the mount destination after following symlinks in the container's filesystem.
CRIU splits at the first "]:", so a key containing "]:" changes which host path
is mounted. This tool follows the same links offline and reports such keys.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import posixpath
import re
import sys
import tarfile
import tempfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import IO, Any

import zstandard

DELIMITER = "]:"
SEVERITIES = ("medium", "high", "critical")
MAX_LINKS = 255
MAX_JSON = 64 * 1024 * 1024
GIB = 1024 ** 3
DIGEST = re.compile(r"([a-z0-9]+):([0-9a-f]{32,128})")
# Destinations that engines and Kubernetes commonly bind-mount by themselves.
COMMON_MOUNTS = (
    "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/dev/shm", "/dev/termination-log",
    "/run/.containerenv", "/run/secrets", "/var/run/secrets/kubernetes.io/serviceaccount",
)


class ScanError(Exception):
    """The input could not be read completely, so no verdict is possible."""


@dataclass
class Finding:
    severity: str
    rule: str
    subject: str
    path: str
    resolved: str
    message: str


@dataclass
class Report:
    subjects: list[str] = field(default_factory=list)
    links: int = 0
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class Node:
    """A file, directory or symlink in a container filesystem."""

    __slots__ = ("children", "target")

    def __init__(self, target: str | None = None, is_dir: bool = False) -> None:
        self.target = target
        self.children: dict[str, Node] | None = {} if is_dir else None


def split_path(path: str) -> list[str]:
    return [p for p in posixpath.normpath("/" + path).split("/") if p]


class RootFS:
    """Merged view of image layers, holding only names and symlink targets."""

    def __init__(self) -> None:
        self.root = Node(is_dir=True)

    def resolve(self, path: str) -> str:
        """Follow symlinks inside the root. Missing parts are kept as written."""
        todo = [p for p in path.split("/") if p][::-1]
        names: list[str] = []
        nodes: list[Node | None] = [self.root]
        followed = 0
        while todo:
            part = todo.pop()
            if part == ".":
                continue
            if part == "..":
                if names:
                    names.pop()
                    nodes.pop()
                continue
            here = nodes[-1]
            node = here.children.get(part) if here and here.children is not None else None
            if node is not None and node.target is not None:
                followed += 1
                if followed > MAX_LINKS:
                    break  # a loop: the runtime fails here as well
                if node.target.startswith("/"):
                    names, nodes = [], [self.root]
                todo.extend([p for p in node.target.split("/") if p][::-1])
                continue
            names.append(part)
            nodes.append(node)
        return "/" + "/".join(names)

    def _directory(self, path: str) -> Node:
        """Return the directory at path, creating it and following links."""
        here = self.root
        for part in split_path(self.resolve(path)):
            assert here.children is not None
            child = here.children.get(part)
            if child is None or child.children is None:
                child = here.children[part] = Node(is_dir=True)
            here = child
        return here

    def put(self, path: str, node: Node) -> None:
        parts = split_path(path)
        if not parts:
            return
        siblings = self._directory("/".join(parts[:-1])).children
        assert siblings is not None
        old = siblings.get(parts[-1])
        if node.children is not None and old is not None and old.children is not None:
            return  # a directory entry over a directory keeps its content
        siblings[parts[-1]] = node

    def get(self, path: str) -> Node | None:
        """Look up path without following its last component."""
        parts = split_path(path)
        here: Node | None = self.root
        for part in split_path(self.resolve("/".join(parts[:-1]))) + parts[-1:]:
            here = here.children.get(part) if here and here.children is not None else None
        return here

    def delete(self, path: str) -> None:
        parts = split_path(path)
        parent = self.get("/".join(parts[:-1])) if len(parts) > 1 else self.root
        if parts and parent is not None and parent.children is not None:
            parent.children.pop(parts[-1], None)

    def apply_tar(self, tar: tarfile.TarFile) -> None:
        """Apply one layer, including whiteouts (deletions of lower files)."""
        members = read_members(tar)
        for member in members:  # deletions only concern the layers below
            parent, name = posixpath.split(posixpath.normpath("/" + member.name))
            if name == ".wh..wh..opq":
                self._directory(parent).children = {}
            elif name.startswith(".wh.") and not name.startswith(".wh..wh."):
                self.delete(posixpath.join(parent, name[4:]))
        for member in members:
            if posixpath.basename(member.name).startswith(".wh."):
                continue
            if member.issym():
                self.put(member.name, Node(target=member.linkname))
            elif member.islnk():
                original = self.get(member.linkname)
                self.put(member.name, Node(target=original.target if original else None))
            else:
                self.put(member.name, Node(is_dir=member.isdir()))

    def apply_directory(self, top: Path) -> None:
        def fail(error: OSError) -> None:
            raise ScanError(f"cannot read {error.filename}: {error.strerror}")

        for current, dirs, files in os.walk(top, onerror=fail):
            base = os.path.relpath(current, top)
            for name in dirs + files:
                full = os.path.join(current, name)
                target = os.readlink(full) if os.path.islink(full) else None
                is_dir = target is None and name in dirs
                self.put(os.path.join(base, name), Node(target, is_dir))

    def walk(self) -> Iterator[tuple[str, Node]]:
        stack = [("", self.root)]
        while stack:
            path, node = stack.pop()
            if path:
                yield path, node
            for name, child in (node.children or {}).items():
                stack.append((f"{path}/{name}", child))


def read_members(tar: tarfile.TarFile) -> list[tarfile.TarInfo]:
    members = tar.getmembers()
    # tarfile silently stops at a damaged header; the rest would go unseen.
    assert tar.fileobj is not None
    tar.fileobj.seek(tar.offset)
    end = tar.fileobj.read(512)
    if end.strip(b"\0"):
        raise ScanError("damaged tar header, the rest of the archive cannot be read")
    if not end:
        raise ScanError("tar has no end marker, so it may be cut off")
    return members


def unzstd(stream: IO[bytes]) -> Iterator[bytes]:
    """Decompress all frames. Unlike stream_reader, notice a cut-off frame."""
    frame = None
    while data := stream.read(64 * 1024):
        while data:
            frame = frame or zstandard.ZstdDecompressor().decompressobj()
            yield frame.decompress(data)
            data = frame.unused_data
            if frame.eof:
                frame = None
    if frame is not None:
        raise ScanError("zstd data ends too early")


def open_tar(stream: IO[bytes], limit: int) -> tarfile.TarFile:
    """Open a plain, gzip or zstd tar. Compressed data goes to a temp file."""
    magic = stream.read(4)
    stream.seek(0)
    chunks: Iterator[bytes] | None = None
    if magic[:2] == b"\x1f\x8b":
        unzipped = gzip.GzipFile(fileobj=stream)
        chunks = iter(lambda: unzipped.read(1024 * 1024), b"")
    elif magic == b"\x28\xb5\x2f\xfd":
        chunks = unzstd(stream)
    if chunks is not None:
        stream = tempfile.TemporaryFile()
        size = 0
        for chunk in chunks:
            size += len(chunk)
            if size > limit:
                raise ScanError("unpacks to more than --max-unpacked-gib allows")
            stream.write(chunk)
        stream.seek(0)
    return tarfile.open(fileobj=stream, mode="r:")


Opener = Callable[[str], "IO[bytes] | None"]


def tar_opener(tar: tarfile.TarFile) -> Opener:
    members = {posixpath.normpath(m.name): m for m in read_members(tar)}

    def open_member(name: str) -> IO[bytes] | None:
        member = members.get(posixpath.normpath(name))
        try:
            return tar.extractfile(member) if member else None
        except KeyError:  # a link to a file that is not in the archive
            return None
    return open_member


def dir_opener(top: Path) -> Opener:
    def open_file(name: str) -> IO[bytes] | None:
        path = top / name
        return path.open("rb") if path.is_file() else None
    return open_file


def load_json(stream: IO[bytes] | None, name: str) -> Any:
    if stream is None:
        raise ScanError(f"{name} is missing")
    data = stream.read(MAX_JSON + 1)
    if len(data) > MAX_JSON:
        raise ScanError(f"{name} is too large")
    try:
        return json.loads(data)
    except ValueError as error:
        raise ScanError(f"{name} is not valid JSON") from error


def blob_path(descriptor: dict[str, Any]) -> str:
    match = DIGEST.fullmatch(str(descriptor.get("digest")))
    if not match:
        raise ScanError("malformed digest in image index or manifest")
    return f"blobs/{match[1]}/{match[2]}"


def bind_mounts(spec: dict[str, Any]) -> list[str]:
    return [m["destination"] for m in spec.get("mounts") or []
            if m.get("destination") and (m.get("type") == "bind"
                                         or {"bind", "rbind"} & set(m.get("options") or []))]


class Scanner:
    def __init__(self, mounts: list[str], base: Path | None, limit: int) -> None:
        self.mounts = mounts
        self.base = base
        self.limit = limit
        self.report = Report()

    def scan(self, path: Path) -> None:
        name = str(path)
        if path.is_dir():
            if (path / "index.json").is_file() and (path / "blobs").is_dir():
                self.scan_image(name, dir_opener(path))
            else:
                rootfs = RootFS()
                rootfs.apply_directory(path)
                self.check(name, rootfs, COMMON_MOUNTS)
            return
        with path.open("rb") as stream, open_tar(stream, self.limit) as tar:
            opener = tar_opener(tar)
            if opener("spec.dump"):
                self.scan_checkpoint(name, opener)
            elif opener("manifest.json") or opener("index.json"):
                self.scan_image(name, opener)
            else:
                rootfs = RootFS()
                rootfs.apply_tar(tar)
                self.check(name, rootfs, COMMON_MOUNTS)

    def images(self, opener: Opener) -> Iterator[tuple[str, dict[str, Any], list[str]]]:
        """Yield (label, config, layer files) for every image in an archive."""
        if stream := opener("manifest.json"):  # docker save
            for entry in load_json(stream, "manifest.json"):
                config = load_json(opener(entry["Config"]), entry["Config"])
                yield ", ".join(entry.get("RepoTags") or []), config, entry["Layers"]
            return
        queue = [(d, 0) for d in load_json(opener("index.json"), "index.json")["manifests"]]
        while queue:
            descriptor, depth = queue.pop(0)
            if "vnd.docker.reference.type" in (descriptor.get("annotations") or {}):
                continue  # build attestation, not a filesystem
            blob = blob_path(descriptor)
            platform = descriptor.get("platform") or {}
            label = "/".join(str(platform[k]) for k in ("os", "architecture", "variant")
                             if platform.get(k))
            stream = opener(blob)
            if stream is None:
                self.report.warnings.append(f"{label or blob}: not in this archive, not checked")
                continue
            manifest = load_json(stream, blob)
            if "manifests" in manifest:
                if depth >= 4:
                    raise ScanError("image index is nested too deeply")
                queue.extend((d, depth + 1) for d in manifest["manifests"])
                continue
            config = load_json(opener(blob_path(manifest["config"])), "image config")
            yield label, config, [blob_path(layer) for layer in manifest["layers"]]

    def scan_image(self, name: str, opener: Opener) -> None:
        found = False
        for label, config, layers in self.images(opener):
            found = True
            subject = f"{name} ({label})" if label else name
            rootfs = RootFS()
            checkpoint = False
            for layer in layers:
                stream = opener(layer)
                if stream is None:
                    raise ScanError(f"layer {layer} is missing")
                with open_tar(stream, self.limit) as tar:
                    inner = tar_opener(tar)
                    if inner("spec.dump") and inner("config.dump"):
                        checkpoint = True  # a checkpoint packed as an image
                        self.scan_checkpoint(subject, inner)
                    else:
                        rootfs.apply_tar(tar)
            if not checkpoint:
                volumes = (config.get("config") or {}).get("Volumes") or {}
                self.check(subject, rootfs, (*COMMON_MOUNTS, *volumes))
        if not found:
            raise ScanError("no image found in the archive")

    def base_rootfs(self) -> RootFS:
        assert self.base is not None
        rootfs = RootFS()
        if self.base.is_dir() and not (self.base / "index.json").is_file():
            rootfs.apply_directory(self.base)
            return rootfs
        if self.base.is_dir():
            self._apply_single_image(rootfs, dir_opener(self.base))
            return rootfs
        with self.base.open("rb") as stream, open_tar(stream, self.limit) as tar:
            opener = tar_opener(tar)
            if opener("manifest.json") or opener("index.json"):
                self._apply_single_image(rootfs, opener)
            else:
                rootfs.apply_tar(tar)
        return rootfs

    def _apply_single_image(self, rootfs: RootFS, opener: Opener) -> None:
        images = list(self.images(opener))
        if len(images) != 1:
            raise ScanError(f"--base must hold exactly one image, found {len(images)}")
        for layer in images[0][2]:
            stream = opener(layer)
            if stream is None:
                raise ScanError(f"layer {layer} is missing")
            with open_tar(stream, self.limit) as tar:
                rootfs.apply_tar(tar)

    def scan_checkpoint(self, name: str, opener: Opener) -> None:
        spec = load_json(opener("spec.dump"), "spec.dump")
        if self.base:
            rootfs = self.base_rootfs()
        else:
            rootfs = RootFS()
            stream = opener("config.dump")
            meta = load_json(stream, "config.dump") if stream else {}
            image = meta.get("rootfsImageName") or "unknown"
            self.report.warnings.append(
                f"{name}: the base image ({image}) is not part of a checkpoint; add it with --base")
        if stream := opener("deleted.files"):
            for path in load_json(stream, "deleted.files"):
                rootfs.delete(path)
        if stream := opener("rootfs-diff.tar"):
            with open_tar(stream, self.limit) as tar:
                rootfs.apply_tar(tar)
        else:
            self.report.warnings.append(
                f"{name}: no rootfs-diff.tar, so links made while it ran cannot be checked")
        self.check(name, rootfs, tuple(bind_mounts(spec)))

    def check(self, subject: str, rootfs: RootFS, mounts: tuple[str, ...]) -> None:
        self.report.subjects.append(subject)

        def add(severity: str, rule: str, path: str, resolved: str, message: str) -> None:
            self.report.findings.append(Finding(severity, rule, subject, path, resolved, message))

        for mount in dict.fromkeys((*mounts, *self.mounts)):
            resolved = rootfs.resolve(mount)
            if DELIMITER in resolved:
                add("critical", "mount-key", mount, resolved,
                    "a bind mount here gets a key that CRIU splits in the wrong place")
        for path, node in sorted(rootfs.walk(), key=lambda item: item[0]):
            parent, name = posixpath.split(path)
            self.report.links += node.target is not None
            if DELIMITER in parent:
                continue  # the directory above is reported already
            if node.target is not None:
                resolved = rootfs.resolve(path)
                if DELIMITER in resolved:
                    add("high", "split-link", path, resolved,
                        "any bind mount at or below this link gets a split key")
            elif DELIMITER in name:
                add("medium", "split-name", path, path,
                    "a bind mount at or below this name gets a split key")


def printable(text: str) -> str:
    """Escape control and undecodable characters taken from an image."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def print_text(report: Report) -> None:
    for f in report.findings:
        print(f"{f.severity.upper():<8} {f.rule:<10} {printable(f.path)}  [{printable(f.subject)}]")
        if f.resolved != f.path:
            print(f"         resolves to {printable(f.resolved)}")
        print(f"         {f.message}")
    print(f"{len(report.subjects)} filesystem(s), {report.links} symlink(s) checked, "
          f"{len(report.findings)} finding(s)")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="restore_link_check.py",
        description="Find symlinks in container images and checkpoints that can redirect a mount "
                    "on restore (runc CVE-2026-119101).",
        epilog="exit codes: 0 nothing at or above --fail-on, 1 findings, 2 error")
    parser.add_argument("paths", nargs="+", type=Path, metavar="PATH",
                        help="docker/podman save archive, OCI layout, checkpoint archive, "
                             "or a root filesystem (tar or directory)")
    parser.add_argument("--base", type=Path,
                        help="image the checkpointed container was started from")
    parser.add_argument("--mount", action="append", default=[], metavar="DEST",
                        help="extra bind mount destination to test (repeatable)")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="medium")
    parser.add_argument("--strict", action="store_true",
                        help="exit 2 when there are warnings but no failure")
    parser.add_argument("--json", action="store_true", help="write JSON")
    parser.add_argument("--max-unpacked-gib", type=float, default=20, metavar="N",
                        help="stop if one archive or layer unpacks to more (default: 20)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    scanner = Scanner(args.mount, args.base, int(args.max_unpacked_gib * GIB))
    for path in args.paths:
        try:
            scanner.scan(path)
        except (ScanError, OSError, EOFError, tarfile.TarError, zlib.error,
                zstandard.ZstdError) as error:
            print(f"error: {printable(f'{path}: {error}')}", file=sys.stderr)
            return 2
        except (KeyError, TypeError, AttributeError) as error:
            print(f"error: {printable(str(path))}: unexpected metadata ({error!r})",
                  file=sys.stderr)
            return 2
    report = scanner.report
    report.findings.sort(key=lambda f: -SEVERITIES.index(f.severity))
    for warning in report.warnings:
        print(f"warning: {printable(warning)}", file=sys.stderr)
    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        print_text(report)
    threshold = SEVERITIES.index(args.fail_on)
    if any(SEVERITIES.index(f.severity) >= threshold for f in report.findings):
        return 1
    return 2 if args.strict and report.warnings else 0


if __name__ == "__main__":
    sys.exit(main())
