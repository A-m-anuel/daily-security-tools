#!/usr/bin/env python3
"""Audit Terraform/OpenTofu repositories for provider and module pinning gaps.

On 5 December 2026 two HashiCorp automation accounts pushed secret-stealing
workflows into about a dozen HashiCorp repositories, including the AWS, Google
and Azure Terraform providers, and release and signing credentials were reported
to have left CI (bulletin HCSEC-2026-64). HashiCorp found no tampered release,
and its advice is to pin versions with dependency lock files and pause
automatic upgrades.

A signature check alone does not help if the signing credentials are what was
exposed. What protects a pipeline is a committed ``.terraform.lock.hcl`` whose
checksums were recorded before the incident, plus CI that refuses to change it.
This tool reads Terraform files, lock files and CI scripts as plain text (it
never runs ``terraform``) and reports where that protection is missing.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator

SEVERITIES = ("info", "low", "medium", "high")
SKIP_DIRS = {".git", ".terraform", "node_modules", ".venv", "venv", "__pycache__"}
LOCK_NAME = ".terraform.lock.hcl"
CI_NAMES = {".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml", "makefile",
            "bitbucket-pipelines.yml", "atlantis.yaml", "atlantis.yml"}
CI_SUFFIXES = {".sh", ".bash", ".mk"}
MAX_BYTES = 2_000_000

INIT_RE = re.compile(r"\b(?:terraform|tofu|terragrunt)\s+(?:-chdir=\S+\s+)?init\b[^\n]*")
UPGRADE_RE = re.compile(r"(?:^|\s)-upgrade(?:=true)?(?=\s|$)")
READONLY_RE = re.compile(r"-lockfile[= ]readonly")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
EXACT_VERSION_RE = re.compile(r"^\s*=?\s*v?\d+\.\d+\.\d+(?:[-+][\w.]+)?\s*$")
REGISTRY_MODULE_RE = re.compile(r"^(?:[\w.-]+/)?[\w-]+/[\w-]+/[\w-]+$")


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    message: str


@dataclass
class LockEntry:
    version: str
    constraints: str | None
    hashes: list[str]


@dataclass
class Provider:
    name: str
    source: str
    version: str | None


def strip_comments(text: str) -> str:
    """Remove #, // and /* */ comments while leaving string contents intact."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == "#" or text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def block_body(text: str, open_idx: int) -> str:
    """Return the text between the brace at open_idx and its matching brace."""
    depth, i, in_str = 0, open_idx, False
    while i < len(text):
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
        i += 1
    return text[open_idx + 1:]


def iter_blocks(text: str, header: str) -> Iterator[tuple[str | None, str]]:
    """Yield (label, body) for blocks like `header "label" {` or `header {`."""
    pattern = re.compile(r'(?:^|[\s{])' + re.escape(header) + r'(?:\s+"([^"]*)")?\s*\{', re.M)
    for m in pattern.finditer(text):
        yield m.group(1), block_body(text, m.end() - 1)


def attr(body: str, name: str) -> str | None:
    """Return a top-level string attribute value from a block body."""
    depth = 0
    for line in body.splitlines():
        if depth == 0:
            m = re.search(r'(?:^|[\s{,])' + re.escape(name) + r'\s*=\s*"([^"]*)"', line)
            if m:
                return m.group(1)
        depth += line.count("{") - line.count("}")
    return None


def parse_required_providers(text: str) -> list[Provider]:
    found: list[Provider] = []
    for _, tf_body in iter_blocks(text, "terraform"):
        for _, rp in iter_blocks(tf_body, "required_providers"):
            for m in re.finditer(r'([A-Za-z][\w-]*)\s*=\s*(\{|"([^"]*)")', rp):
                name = m.group(1)
                if name in {"source", "version", "configuration_aliases"}:
                    continue
                if m.group(2) == "{":
                    body = block_body(rp, m.end() - 1)
                    found.append(Provider(name, attr(body, "source") or f"hashicorp/{name}",
                                          attr(body, "version")))
                else:  # legacy shorthand: aws = "~> 5.0"
                    found.append(Provider(name, f"hashicorp/{name}", m.group(3)))
    return found


def parse_lock(text: str) -> dict[str, LockEntry]:
    entries: dict[str, LockEntry] = {}
    for addr, body in iter_blocks(strip_comments(text), "provider"):
        if not addr:
            continue
        hashes_m = re.search(r"hashes\s*=\s*\[(.*?)\]", body, re.S)
        hashes = re.findall(r'"([^"]+)"', hashes_m.group(1)) if hashes_m else []
        entries[addr.lower()] = LockEntry(attr(body, "version") or "", attr(body, "constraints"), hashes)
    return entries


def lock_lookup(lock: dict[str, LockEntry], source: str) -> tuple[str, LockEntry] | None:
    src = source.lower()
    parts = src.split("/")
    for addr, entry in lock.items():
        if len(parts) == 3 and addr == src:
            return addr, entry
        if len(parts) == 2 and addr.split("/")[-2:] == parts:
            return addr, entry
    return None


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v.split("-")[0].split("+")[0])[:3])


def load_holds(path: Path) -> dict[str, str]:
    """Hold list lines: `<provider source> <= <version>`; '#' starts a comment."""
    holds: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"(\S+)\s*<=\s*(\S+)$", line)
        if not m:
            raise ValueError(f"bad hold line: {raw!r}")
        holds[m.group(1).lower()] = m.group(2)
    return holds


class Auditor:
    def __init__(self, holds: dict[str, str] | None = None, min_platforms: int = 1) -> None:
        self.holds = holds or {}
        self.min_platforms = min_platforms
        self.findings: list[Finding] = []

    def add(self, rule: str, severity: str, path: Path, message: str) -> None:
        self.findings.append(Finding(rule, severity, str(path), message))

    def scan(self, root: Path) -> None:
        tf_dirs: dict[Path, list[Path]] = {}
        ci_files: list[Path] = []
        ignores: list[tuple[Path, list[str]]] = []
        for path in walk(root):
            name = path.name.lower()
            if path.suffix == ".tf":
                tf_dirs.setdefault(path.parent, []).append(path)
            elif name == ".gitignore":
                ignores.append((path, path.read_text(encoding="utf-8", errors="replace").splitlines()))
            elif (name in CI_NAMES or path.suffix in CI_SUFFIXES
                  or (".github/workflows" in path.as_posix() and path.suffix in {".yml", ".yaml"})
                  or (name.endswith((".gitlab-ci.yml", ".gitlab-ci.yaml")))):
                ci_files.append(path)
        for directory, files in sorted(tf_dirs.items()):
            self.check_module_dir(directory, files, ignores)
        for ci in ci_files:
            self.check_ci(ci)

    def check_module_dir(self, directory: Path, files: list[Path],
                         ignores: list[tuple[Path, list[str]]]) -> None:
        text = "\n".join(strip_comments(read(f)) for f in sorted(files))
        providers = parse_required_providers(text)
        declared = {p.name for p in providers}
        for label, _ in iter_blocks(text, "provider"):
            if label and label not in declared:
                providers.append(Provider(label, f"hashicorp/{label}", None))
                declared.add(label)
        lock_path = directory / LOCK_NAME
        is_root = lock_path.exists() or bool(re.search(r'\bbackend\s+"|\bcloud\s*\{', text)) \
            or any(True for _ in iter_blocks(text, "provider"))

        for p in providers:
            v = (p.version or "").strip()
            if not v:
                self.add("unconstrained-provider", "medium", directory,
                         f"provider '{p.source}' has no version constraint; any release can be selected")
            elif all(op.strip().startswith((">", "!=")) for op in v.split(",")):
                self.add("open-ended-constraint", "low", directory,
                         f"provider '{p.source}' constraint '{v}' has no upper bound")
        self.check_modules(directory, text)

        if not is_root:
            return
        if not lock_path.exists():
            if providers:
                self.add("missing-lock-file", "high", directory,
                         f"root module uses {len(providers)} provider(s) but has no {LOCK_NAME}; "
                         "every init picks and trusts whatever the registry serves")
            return
        for ig_path, patterns in ignores:
            if is_ignored(lock_path, ig_path, patterns):
                self.add("lock-file-ignored", "high", ig_path,
                         f"{LOCK_NAME} is git-ignored, so pinned checksums never reach CI")
        lock = parse_lock(read(lock_path))
        for p in providers:
            hit = lock_lookup(lock, p.source)
            if hit is None:
                self.add("provider-not-locked", "high", lock_path,
                         f"provider '{p.source}' is required but missing from the lock file")
                continue
            addr, entry = hit
            self.check_lock_entry(lock_path, addr, entry)

    def check_lock_entry(self, lock_path: Path, addr: str, entry: LockEntry) -> None:
        hashes, version = entry.hashes, entry.version
        if not hashes:
            self.add("lock-without-hashes", "high", lock_path,
                     f"{addr} {version} has no checksums; nothing is verified on install")
            return
        h1 = [h for h in hashes if h.startswith("h1:")]
        zh = [h for h in hashes if h.startswith("zh:")]
        if not zh and len(h1) < max(self.min_platforms, 2):
            self.add("single-platform-lock", "medium", lock_path,
                     f"{addr} {version} has {len(h1)} h1 checksum(s) and no zh checksums; other "
                     "platforms fail init and the lock tends to get regenerated without review "
                     "(fix with `terraform providers lock -platform=...`)")
        elif self.min_platforms > 1 and len(h1) < self.min_platforms:
            self.add("too-few-platforms", "low", lock_path,
                     f"{addr} {version} has {len(h1)} h1 checksum(s); expected at least {self.min_platforms}")
        held = self.holds.get(addr) or self.holds.get("/".join(addr.split("/")[-2:]))
        if held and version and version_tuple(version) > version_tuple(held):
            self.add("version-above-hold", "high", lock_path,
                     f"{addr} is locked at {version}, above the hold at {held}; review before applying")

    def check_modules(self, directory: Path, text: str) -> None:
        for name, body in iter_blocks(text, "module"):
            source = attr(body, "source") or ""
            version = attr(body, "version")
            where = f"module '{name}' ({source})"
            if source.startswith((".", "/")):
                continue
            if REGISTRY_MODULE_RE.match(source):
                if not version:
                    self.add("unpinned-module", "medium", directory,
                             f"{where} has no version; the lock file does not cover modules")
                elif not EXACT_VERSION_RE.match(version):
                    self.add("loose-module-version", "low", directory,
                             f"{where} uses version '{version}'; modules are not locked, pin an exact version")
            elif source.startswith(("git::", "github.com/", "gitlab.com/", "bitbucket.org/")) \
                    or ".git" in source:
                ref = re.search(r"[?&]ref=([^&]+)", source)
                if not ref:
                    self.add("unpinned-module", "medium", directory,
                             f"{where} has no ?ref=; it follows the default branch")
                elif not SHA_RE.match(ref.group(1)):
                    self.add("mutable-module-ref", "low", directory,
                             f"{where} pins ref '{ref.group(1)}', a tag or branch that can move; use a commit SHA")

    def check_ci(self, path: Path) -> None:
        for lineno, line in enumerate(read(path).splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            m = INIT_RE.search(line)
            if not m:
                continue
            cmd = m.group(0)
            loc = f"{path}:{lineno}"
            if UPGRADE_RE.search(cmd):
                self.findings.append(Finding("ci-init-upgrade", "high", loc,
                                             "CI runs init with -upgrade, which ignores the lock file "
                                             "and takes the newest matching release"))
            elif not READONLY_RE.search(cmd):
                self.findings.append(Finding("ci-init-not-readonly", "low", loc,
                                             "CI runs init without -lockfile=readonly, so a changed lock "
                                             "file is accepted silently"))


def is_ignored(lock_path: Path, ig_path: Path, patterns: list[str]) -> bool:
    try:
        rel = lock_path.relative_to(ig_path.parent).as_posix()
    except ValueError:
        return False
    ignored = False
    for raw in patterns:
        pat = raw.strip()
        if not pat or pat.startswith("#"):
            continue
        negate = pat.startswith("!")
        pat = pat[1:] if negate else pat
        pat = pat.rstrip("/")
        anchored = pat.startswith("/") or "/" in pat.strip("*/")
        pat = pat.lstrip("/")
        if pat.startswith("**/"):
            pat, anchored = pat[3:], False
        if anchored:
            match = fnmatch.fnmatch(rel, pat)
        else:
            match = fnmatch.fnmatch(Path(rel).name, pat)
        if match:
            ignored = not negate
    return ignored


def walk(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]) \
                or path.name in SKIP_DIRS:
            continue
        if path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_BYTES:
            yield path


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tf_lock_audit.py",
        description="Find Terraform/OpenTofu provider and module pinning gaps: missing or "
                    "ignored lock files, unlocked providers, single-platform checksums, "
                    "`init -upgrade` in CI and unpinned modules.")
    p.add_argument("paths", nargs="*", default=["."], help="repositories or folders to scan (default: .)")
    p.add_argument("--hold", metavar="FILE",
                   help="hold list: lines like 'hashicorp/aws <= 6.20.0'; locked versions above are flagged")
    p.add_argument("--min-platforms", type=int, default=1, metavar="N",
                   help="expect at least N h1 checksums per provider (one per OS/CPU you run)")
    p.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                   help="lowest severity that makes the exit code 1 (default: medium)")
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        holds = load_holds(Path(args.hold)) if args.hold else {}
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    auditor = Auditor(holds, args.min_platforms)
    for raw in args.paths:
        path = Path(raw)
        if not path.exists():
            print(f"error: {raw} does not exist", file=sys.stderr)
            return 2
        auditor.scan(path)
    findings = sorted(auditor.findings, key=lambda f: (-SEVERITIES.index(f.severity), f.path, f.rule))
    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif not findings:
        print("No pinning gaps found.")
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule}: {f.path}\n    {f.message}")
        counts = {s: sum(f.severity == s for f in findings) for s in reversed(SEVERITIES)}
        print("\n" + ", ".join(f"{n} {s}" for s, n in counts.items() if n))
    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
