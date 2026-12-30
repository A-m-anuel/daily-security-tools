#!/usr/bin/env python3
"""Audit installed Ansible collections and roles after the December 2026 Galaxy breach.

An attacker ran code on galaxy.ansible.com's collection import workers from
7 December 2026 until Galaxy went offline on 26 December, and reached Galaxy's
secrets, API tokens and linked GitHub OAuth tokens. No altered collection has
been reported, but no all-clear has been given either, and
``ansible-galaxy collection verify`` compares a collection with the same
server that was compromised.

This tool answers the offline questions instead, without running Ansible or
contacting any server:

* which collections and roles were pulled from galaxy.ansible.com in the window;
* whether installed files still match the collection's own FILES.json, and
  whether files were added that FILES.json does not list;
* whether a collection differs from a reference checkout of the publisher's
  git tag (``--reference ns.name=DIR``);
* whether any of the attacker's reported upload names are installed;
* whether requirements files pin content, or only ask Galaxy for "a version".
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

import yaml

SEVERITIES = ("info", "low", "medium", "high")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
META_FILES = {"MANIFEST.json", "FILES.json"}
# Files that legitimately differ between a git tag and a built collection.
REF_IGNORE = {"MANIFEST.json", "FILES.json", "galaxy.yml", ".git", ".github", "__pycache__"}
CODE_SUFFIXES = {".py", ".ps1", ".psm1", ".sh", ".bash", ".pl", ".rb", ".so", ".pth"}
# Collection names the attacker uploaded, as reported by Lava and StepSecurity.
ATTACKER_NAME_RE = re.compile(r"^(?:exfilpoc|exfilprobe\d*)$")
DEFAULT_SERVER = "galaxy.ansible.com"
DEFAULT_SINCE = "2026-12-07"
DEFAULT_UNTIL = "2026-12-27"  # exclusive: Galaxy went offline on 26 December
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
EXACT_RE = re.compile(r"^\s*=*\s*v?\d+(?:\.\d+)*(?:[-+][\w.]+)?\s*$")
ROLE_DATE_FORMATS = ("%a %b %d %H:%M:%S %Y", "%c")


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    message: str


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def load_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, yaml.YAMLError):
        return None


def parse_day(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)


def mtime(path: Path) -> datetime:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)


class Auditor:
    def __init__(self, since: datetime, until: datetime, server: str = DEFAULT_SERVER,
                 references: dict[str, Path] | None = None) -> None:
        self.since = since
        self.until = until
        self.server = server
        self.references = references or {}
        self.findings: list[Finding] = []
        self.collections: list[dict[str, Any]] = []
        self.base = Path(".")

    # -- helpers ---------------------------------------------------------
    def add(self, rule: str, severity: str, path: Path, message: str) -> None:
        try:
            shown = path.resolve().relative_to(self.base.resolve())
        except ValueError:
            shown = path
        self.findings.append(Finding(rule, severity, str(shown), message))

    def in_window(self, when: datetime) -> bool:
        return self.since <= when < self.until

    def window_text(self) -> str:
        last = self.until - timedelta(days=1)
        return f"{self.since:%Y-%m-%d} to {last:%Y-%m-%d}"

    # -- entry point -----------------------------------------------------
    def scan(self, root: Path) -> None:
        self.base = root if root.is_dir() else root.parent
        if root.is_file():
            self.check_requirements(root)
            return
        for dirpath, dirnames, filenames in os.walk(root):
            d = Path(dirpath)
            if d.name == "ansible_collections":
                self.scan_collections_root(d)
                dirnames[:] = []
                continue
            dirnames[:] = [n for n in dirnames if n not in SKIP_DIRS]
            if (d / "meta" / ".galaxy_install_info").is_file():
                self.check_role(d)
            for name in filenames:
                if re.match(r"^requirements[\w.-]*\.ya?ml$", name) or name == "galaxy-requirements.yml":
                    self.check_requirements(d / name)

    # -- collections -----------------------------------------------------
    def scan_collections_root(self, root: Path) -> None:
        infos: dict[str, Path] = {}
        for entry in root.iterdir():
            m = re.match(r"^([\w]+)\.([\w]+)-(.+)\.info$", entry.name)
            if m and entry.is_dir():
                infos[f"{m.group(1)}.{m.group(2)}"] = entry
        for ns_dir in sorted(p for p in root.iterdir() if p.is_dir() and "." not in p.name):
            for coll in sorted(p for p in ns_dir.iterdir() if p.is_dir()):
                self.check_collection(coll, f"{ns_dir.name}.{coll.name}", infos.get(f"{ns_dir.name}.{coll.name}"))

    def check_collection(self, coll: Path, fqcn: str, info_dir: Path | None) -> None:
        manifest = load_json(coll / "MANIFEST.json")
        version = str(((manifest or {}).get("collection_info") or {}).get("version") or "?")
        galaxy: dict[str, Any] = {}
        if info_dir and (info_dir / "GALAXY.yml").is_file():
            data = load_yaml(info_dir / "GALAXY.yml")
            galaxy = data if isinstance(data, dict) else {}
        server = str(galaxy.get("server") or galaxy.get("download_url") or "")
        record = {"collection": fqcn, "version": str(galaxy.get("version") or version),
                  "server": server or None, "path": str(coll)}
        self.collections.append(record)

        name = fqcn.split(".", 1)[1]
        if ATTACKER_NAME_RE.match(name):
            self.add("attacker-upload", "high", coll,
                     f"{fqcn} matches a collection name the attacker uploaded to Galaxy on 7 December 2026; "
                     "remove it and treat the host as exposed")

        self.check_window(coll, fqcn, record["version"], server, info_dir, manifest)
        if manifest is None:
            self.add("unverifiable", "low", coll,
                     f"{fqcn} has no readable MANIFEST.json, so its files cannot be checked offline")
        else:
            self.check_integrity(coll, fqcn, manifest)
            if galaxy and not galaxy.get("signatures"):
                self.add("unsigned", "info", coll,
                         f"{fqcn} {record['version']} was installed with no signatures; only the server vouches for it")
        if fqcn in self.references:
            self.check_reference(coll, fqcn, self.references[fqcn])

    def check_window(self, coll: Path, fqcn: str, version: str, server: str,
                     info_dir: Path | None, manifest: dict[str, Any] | None) -> None:
        stamp = info_dir / "GALAXY.yml" if info_dir and (info_dir / "GALAXY.yml").is_file() else coll / "MANIFEST.json"
        if not stamp.is_file():
            return
        when = mtime(stamp)
        if not self.in_window(when):
            return
        if server and self.server not in server:
            return
        source = f"from {server}" if server else "from an unknown server (no GALAXY.yml)"
        self.add("pulled-in-window", "medium", coll,
                 f"{fqcn} {version} was installed {when:%Y-%m-%d} {source}, inside the breach window "
                 f"{self.window_text()}; compare it with the publisher's git tag (--reference)")

    def check_integrity(self, coll: Path, fqcn: str, manifest: dict[str, Any]) -> None:
        fm = manifest.get("file_manifest_file") or {}
        files_path = coll / str(fm.get("name") or "FILES.json")
        files = load_json(files_path)
        if files is None:
            self.add("unverifiable", "low", coll, f"{fqcn} has MANIFEST.json but no readable FILES.json")
            return
        expected = fm.get("chksum_sha256")
        if expected and sha256(files_path) != expected:
            self.add("manifest-mismatch", "high", files_path,
                     f"{fqcn}: FILES.json does not match the checksum in MANIFEST.json; the file list was edited")
        listed: set[str] = set()
        for entry in files.get("files") or []:
            if not isinstance(entry, dict) or entry.get("ftype") != "file":
                continue
            rel = str(entry.get("name") or "")
            if not rel or rel.startswith("/") or ".." in Path(rel).parts:
                continue
            listed.add(rel)
            target = coll / rel
            if not target.is_file():
                self.add("missing-file", "medium", target, f"{fqcn}: {rel} is listed in FILES.json but missing")
            elif entry.get("chksum_sha256") and sha256(target) != entry["chksum_sha256"]:
                self.add("file-hash-mismatch", "high", target,
                         f"{fqcn}: {rel} does not match its FILES.json checksum; it changed after the build")
        for path in walk_files(coll):
            rel = path.relative_to(coll).as_posix()
            if rel in listed or rel in META_FILES or path.suffix == ".pyc":
                continue
            code = path.suffix.lower() in CODE_SUFFIXES or os.access(path, os.X_OK)
            self.add("unlisted-file", "high" if code else "medium", path,
                     f"{fqcn}: {rel} is not in FILES.json" + ("; it is code that Ansible may load" if code else ""))

    def check_reference(self, coll: Path, fqcn: str, ref: Path) -> None:
        if not ref.is_dir():
            self.add("reference-missing", "low", ref, f"reference for {fqcn} is not a directory")
            return
        mine = {p.relative_to(coll).as_posix(): p for p in walk_files(coll, REF_IGNORE)}
        theirs = {p.relative_to(ref).as_posix(): p for p in walk_files(ref, REF_IGNORE)}
        for rel in sorted(mine.keys() - theirs.keys()):
            if mine[rel].suffix == ".pyc":
                continue
            self.add("differs-from-reference", "high", mine[rel], f"{fqcn}: {rel} is not in the reference tree")
        for rel in sorted(mine.keys() & theirs.keys()):
            if sha256(mine[rel]) != sha256(theirs[rel]):
                self.add("differs-from-reference", "high", mine[rel],
                         f"{fqcn}: {rel} differs from the reference tree")
        for rel in sorted(theirs.keys() - mine.keys()):
            self.add("differs-from-reference", "medium", coll / rel,
                     f"{fqcn}: {rel} is in the reference tree but not installed")

    # -- roles -----------------------------------------------------------
    def check_role(self, role: Path) -> None:
        info_path = role / "meta" / ".galaxy_install_info"
        data = load_yaml(info_path)
        data = data if isinstance(data, dict) else {}
        when: datetime | None = None
        raw = str(data.get("install_date") or "")
        for fmt in ROLE_DATE_FORMATS:
            try:
                when = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
                break
            except ValueError:
                continue
        if when is None:
            when = mtime(info_path)
        if self.in_window(when):
            version = data.get("version") or "?"
            self.add("role-pulled-in-window", "medium", role,
                     f"role {role.name} {version} was installed {when:%Y-%m-%d}, inside the breach window "
                     f"{self.window_text()}; Galaxy tells ansible-galaxy which repository to fetch, so "
                     "compare it with the expected upstream commit")

    # -- requirements ----------------------------------------------------
    def check_requirements(self, path: Path) -> None:
        data = load_yaml(path)
        if isinstance(data, list):
            self.check_role_reqs(path, data)
            return
        if not isinstance(data, dict):
            return
        for item in data.get("collections") or []:
            self.check_collection_req(path, item)
        roles = data.get("roles")
        if isinstance(roles, list):
            self.check_role_reqs(path, roles)

    def check_collection_req(self, path: Path, item: Any) -> None:
        if isinstance(item, str):
            item = {"name": item}
        if not isinstance(item, dict):
            return
        name = str(item.get("name") or "")
        kind = str(item.get("type") or "")
        version = str(item.get("version") or "").strip()
        source = str(item.get("source") or "")
        if kind == "git" or name.startswith(("git+", "git@")) or name.endswith(".git"):
            if "," in name and not version:
                version = name.rsplit(",", 1)[1]
            if not SHA_RE.match(version):
                self.add("req-mutable-git-ref", "low", path,
                         f"collection {name} follows git ref '{version or 'default branch'}'; pin a full commit SHA")
            return
        if kind in ("file", "dir", "url", "subdirs") or "/" in name:
            return
        if source and self.server not in source:
            return
        if not version or version == "*":
            self.add("req-unpinned", "medium", path,
                     f"collection {name} has no version, so every install takes whatever Galaxy serves")
        elif not EXACT_RE.match(version):
            self.add("req-version-range", "low", path,
                     f"collection {name} uses range '{version}'; a new upload can be selected without review")
        else:
            self.add("req-version-only", "info", path,
                     f"collection {name} pins {version} by number only; use type: git with a commit SHA "
                     "to pin content")

    def check_role_reqs(self, path: Path, roles: list[Any]) -> None:
        for item in roles:
            if isinstance(item, str):
                item = {"src": item}
            if not isinstance(item, dict):
                continue
            src = str(item.get("src") or item.get("name") or "")
            version = str(item.get("version") or "").strip()
            from_galaxy = "://" not in src and not src.startswith("git") and "." in src
            if from_galaxy and not version:
                self.add("req-role-unpinned", "medium", path,
                         f"role {src} comes from Galaxy with no version; Galaxy picks the repository and ref")
            elif not from_galaxy and src and not SHA_RE.match(version):
                self.add("req-mutable-git-ref", "low", path,
                         f"role {src} follows ref '{version or 'default branch'}'; pin a full commit SHA")


def walk_files(root: Path, ignore: set[str] = SKIP_DIRS) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(n for n in dirnames if n not in ignore and n not in SKIP_DIRS)
        for name in sorted(filenames):
            if name not in ignore:
                p = Path(dirpath) / name
                if p.is_file() and not p.is_symlink():
                    yield p


def parse_reference(value: str) -> tuple[str, Path]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("expected ns.name=DIR")
    fqcn, _, path = value.partition("=")
    if not re.match(r"^\w+\.\w+$", fqcn):
        raise argparse.ArgumentTypeError(f"bad collection name '{fqcn}'")
    return fqcn, Path(path)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="galaxy-pull-audit",
        description="Find Ansible collections and roles pulled from Galaxy during the December 2026 breach "
                    "window, check them offline against FILES.json or a git checkout, and flag unpinned "
                    "requirements.")
    p.add_argument("paths", nargs="*", default=["."],
                   help="folders to scan (collection paths, projects, EE build contexts) or requirements files")
    p.add_argument("--since", default=DEFAULT_SINCE, help=f"window start, YYYY-MM-DD (default {DEFAULT_SINCE})")
    p.add_argument("--until", default=DEFAULT_UNTIL,
                   help=f"window end, exclusive, YYYY-MM-DD (default {DEFAULT_UNTIL})")
    p.add_argument("--server", default=DEFAULT_SERVER,
                   help=f"server name that counts as the affected Galaxy (default {DEFAULT_SERVER})")
    p.add_argument("--reference", action="append", default=[], type=parse_reference, metavar="NS.NAME=DIR",
                   help="compare an installed collection with a checkout of its git tag (repeatable)")
    p.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                   help="lowest severity that makes the exit code 1 (default medium)")
    p.add_argument("--inventory", action="store_true", help="also list every collection found")
    p.add_argument("--json", action="store_true", help="print JSON")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        since, until = parse_day(args.since), parse_day(args.until)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    auditor = Auditor(since, until, args.server, dict(args.reference))
    findings: list[Finding] = []
    inventory: list[dict[str, Any]] = []
    for raw in args.paths:
        path = Path(raw)
        if not path.exists():
            print(f"error: {raw} does not exist", file=sys.stderr)
            return 2
        auditor.findings, auditor.collections = [], []
        auditor.scan(path)
        findings += auditor.findings
        inventory += auditor.collections
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (-order[f.severity], f.rule, f.path))
    threshold = order[args.fail_on]
    failing = [f for f in findings if order[f.severity] >= threshold]

    if args.json:
        out: dict[str, Any] = {"window": {"since": args.since, "until": args.until},
                               "findings": [asdict(f) for f in findings]}
        if args.inventory:
            out["collections"] = inventory
        print(json.dumps(out, indent=2))
    else:
        if args.inventory:
            for c in inventory:
                print(f"  {c['collection']} {c['version']}  server={c['server'] or 'unknown'}")
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule}: {f.path}\n    {f.message}")
        counts = {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}
        summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no findings"
        print(f"{len(inventory)} collection(s) checked; {summary}")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
