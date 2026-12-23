#!/usr/bin/env python3
"""Find Python .pth startup hooks that run code nobody installed on purpose.

Python reads every ``*.pth`` file in a site-packages directory when the
interpreter starts, and runs each line that begins with ``import`` or
``import<TAB>``. Malicious packages use this to run on every Python start,
long after the package itself is removed or quarantined. Python 3.15 adds
``*.start`` files whose ``pkg.mod:callable`` entries also run at startup;
they are checked the same way. This tool reads
site-packages directories as plain files: it never imports anything from
them, and it should itself be run with ``python3 -I -S`` so that the
interpreter running it does not execute the hooks it is looking for.
"""
from __future__ import annotations

import argparse
import base64
import csv
import glob
import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ("info", "low", "medium", "high")
EXEC_PREFIXES = ("import ", "import\t")
SITE_DIR_NAMES = ("site-packages", "dist-packages")
MAX_WALK_DEPTH = 8

# Risky calls in an executable .pth line. A legitimate hook usually imports
# one module and calls one function; these do far more.
SUSPICIOUS = {
    "exec": re.compile(r"\bexec\s*\("),
    "eval": re.compile(r"\beval\s*\("),
    "compile": re.compile(r"\bcompile\s*\("),
    "base64": re.compile(r"\bb(?:64|32|16|85)decode\b|\bbase64\b"),
    "decompress": re.compile(r"\b(?:zlib|lzma|bz2|gzip|marshal)\b"),
    "codecs": re.compile(r"\bcodecs\b"),
    "subprocess": re.compile(r"\bsubprocess\b|\bos\.(?:system|popen|exec\w*|spawn\w*)\b"),
    "network": re.compile(r"\b(?:urllib|http\.client|socket|requests)\b|https?://"),
    "pickle": re.compile(r"\bpickle\b"),
}
LONG_LINE = 300

# .pth names and hook modules from public reports of December 2026 PyPI
# malware (see README references). Matching one is a strong indicator.
KNOWN_BAD_PTH = {
    "py_abi2-log.pth": "DevGating (mailreader/confext)",
}
KNOWN_BAD_MODULES = {
    "py_log2": "DevGating (mailreader/confext)",
    **{name: "Garuda Labs wallet stealers" for name in (
        "bip39_utils", "defi_signer_utils", "eth_account_utils", "eth_keychain_utils",
        "eth_keystore_utils", "eth_seed_utils", "eth_signer_utils", "eth_wallet_utils",
        "py_eth_keystore", "py_eth_wallet", "py_solana_wallet", "tron_wallet_utils",
        "walletconnect_utils", "web3_wallet_utils")},
}
UNSAFE_PATH_PREFIXES = ("/tmp", "/var/tmp", "/dev/shm")


@dataclass
class Finding:
    severity: str
    rule: str
    path: str
    line: int
    message: str
    owner: str | None = None


@dataclass
class SiteIndex:
    """Which installed distribution owns each file, from dist-info RECORD."""

    owners: dict[str, str] = field(default_factory=dict)
    hashes: dict[str, str] = field(default_factory=dict)


def _norm(rel: str) -> str:
    rel = rel.replace("\\", "/")
    return rel[2:] if rel.startswith("./") else rel


def load_dpkg(os_root: Path) -> dict[str, tuple[str, str]]:
    """Map 'usr/lib/...' paths to (package, md5) from dpkg's md5sums files."""
    table: dict[str, tuple[str, str]] = {}
    for md5file in sorted((os_root / "var/lib/dpkg/info").glob("*.md5sums")):
        pkg = md5file.name[: -len(".md5sums")].split(":")[0]
        try:
            text = md5file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for row in text.splitlines():
            digest, _, path = row.partition("  ")
            if path:
                table[path.strip()] = (pkg, digest.strip())
    return table


def index_site(site: Path, dpkg: dict[str, tuple[str, str]] | None = None,
               os_root: Path | None = None) -> SiteIndex:
    index = SiteIndex()
    if dpkg and os_root is not None:
        try:
            prefix = site.resolve().relative_to(os_root.resolve()).as_posix() + "/"
        except ValueError:
            prefix = None
        if prefix:
            for path, (pkg, digest) in dpkg.items():
                if path.startswith(prefix):
                    rel = path[len(prefix):]
                    index.owners[rel] = f"dpkg:{pkg}"
                    index.hashes[rel] = f"md5:{digest}"
    for record in sorted(site.glob("*.dist-info/RECORD")):
        dist = record.parent.name[: -len(".dist-info")]
        try:
            text = record.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for row in csv.reader(text.splitlines()):
            if not row or not row[0]:
                continue
            rel = _norm(row[0])
            index.owners[rel] = dist
            if len(row) > 1 and row[1].startswith("sha256="):
                index.hashes[rel] = row[1][len("sha256="):]
    return index


def file_hash(path: Path) -> str:
    digest = hashlib.sha256(path.read_bytes()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def check_owned(site: Path, rel: str, index: SiteIndex) -> tuple[str | None, bool]:
    """Return (owner, hash_ok) for a file relative to the site directory."""
    owner = index.owners.get(rel)
    expected = index.hashes.get(rel)
    if owner is None or expected is None:
        return owner, owner is not None
    try:
        if expected.startswith("md5:"):
            actual = hashlib.md5((site / rel).read_bytes(), usedforsecurity=False).hexdigest()
            return owner, actual == expected[4:]
        return owner, file_hash(site / rel) == expected
    except OSError:
        return owner, False


def imported_modules(line: str) -> list[str]:
    """Top-level module names a .pth import line loads before anything else."""
    first = line.split(";", 1)[0]
    names = first.strip()[len("import"):]
    mods = []
    for part in names.split(","):
        name = part.strip().split(" as ")[0].strip()
        if name:
            mods.append(name.split(".")[0])
    for match in re.finditer(r"__import__\(\s*['\"]([\w.]+)['\"]", line):
        mods.append(match.group(1).split(".")[0])
    return list(dict.fromkeys(mods))


def referenced_files(line: str) -> list[str]:
    """Files beside the .pth that a hook loads by name, e.g. sitedir + "/x.py"."""
    names = re.findall(r"['\"]/?([\w.-]+\.(?:py|pyc|so|pyd))['\"]", line)
    return list(dict.fromkeys(names))


def audit_file(site: Path, name: str, index: SiteIndex, pth: str, lineno: int) -> list[Finding]:
    path = site / name
    if not path.is_file():
        return []
    owner, ok = check_owned(site, name, index)
    if owner is None:
        return [Finding("high", "unowned-hook-code", name, 0,
                        f"loaded by {pth} line {lineno} but no installed package lists it")]
    if not ok:
        return [Finding("high", "modified-hook-code", name, 0,
                        f"loaded by {pth} line {lineno}; hash differs from the {owner} install record", owner)]
    return []


def module_files(site: Path, module: str) -> list[Path]:
    pkg = site / module
    if pkg.is_dir():
        return sorted(p for p in pkg.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    return [p for p in (site / f"{module}.py",) if p.is_file()] + sorted(
        p for p in site.glob(f"{module}.*") if p.suffix in (".so", ".pyd", ".pyc"))


def audit_module(site: Path, module: str, index: SiteIndex, pth: str, lineno: int) -> list[Finding]:
    findings: list[Finding] = []
    if module in KNOWN_BAD_MODULES:
        findings.append(Finding("high", "known-bad-module", pth, lineno,
                                f"hook imports '{module}', reported as {KNOWN_BAD_MODULES[module]}"))
    files = module_files(site, module)
    if not files:
        return findings  # stdlib or another site dir: nothing local to check
    for path in files:
        rel = path.relative_to(site).as_posix()
        owner, ok = check_owned(site, rel, index)
        if owner is None:
            findings.append(Finding("high", "unowned-hook-code", rel, 0,
                                    f"loaded by {pth} line {lineno} but no installed package lists it"))
        elif not ok:
            findings.append(Finding("high", "modified-hook-code", rel, 0,
                                    f"loaded by {pth} line {lineno}; hash differs from the {owner} install record",
                                    owner))
    return findings


def audit_pth(site: Path, pth: Path, index: SiteIndex) -> list[Finding]:
    rel = pth.relative_to(site).as_posix()
    findings: list[Finding] = []
    owner, hash_ok = check_owned(site, rel, index)
    try:
        text = pth.read_text(encoding="utf-8-sig", errors="replace")  # Python strips a BOM too
    except OSError as exc:
        return [Finding("medium", "unreadable", rel, 0, f"cannot read: {exc}")]

    if pth.name in KNOWN_BAD_PTH:
        findings.append(Finding("high", "known-bad-pth", rel, 0,
                                f"file name reported in {KNOWN_BAD_PTH[pth.name]}", owner))
    if pth.name.startswith("."):
        findings.append(Finding("medium", "hidden-pth", rel, 0,
                                f"hidden {pth.suffix} file; patched Python releases skip it, older ones run it",
                                owner))

    exec_lines = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        if raw.startswith("#") or not raw.strip():
            continue
        is_start = pth.suffix == ".start"
        if is_start or raw.startswith(EXEC_PREFIXES):
            exec_lines += 1
            hits = sorted(name for name, rx in SUSPICIOUS.items() if rx.search(raw))
            if len(raw) > LONG_LINE:
                hits.append(f"{len(raw)} chars")
            if owner is None:
                findings.append(Finding("high", "unowned-exec-hook", rel, lineno,
                                        "runs code at every Python start and belongs to no installed package"))
            elif not hash_ok:
                findings.append(Finding("high", "modified-exec-hook", rel, lineno,
                                        f"runs code at every Python start; content differs from the {owner} install record",
                                        owner))
            if hits:
                findings.append(Finding("medium", "suspicious-exec-hook", rel, lineno,
                                        "startup line uses " + ", ".join(hits), owner))
            modules = [raw.strip().split(":")[0].split(".")[0]] if is_start else imported_modules(raw)
            for module in modules:
                findings.extend(audit_module(site, module, index, rel, lineno))
            for name in referenced_files(raw):
                findings.extend(audit_file(site, name, index, rel, lineno))
        else:
            target = raw.rstrip()
            resolved = os.path.normpath(target if os.path.isabs(target) else str(site / target))
            try:
                inside_site = os.path.commonpath([resolved, str(site)]) == str(site)
            except ValueError:  # different drives on Windows
                inside_site = False
            if resolved.startswith(UNSAFE_PATH_PREFIXES) and not inside_site:
                findings.append(Finding("medium", "unsafe-path-entry", rel, lineno,
                                        f"adds {resolved} to sys.path, where other users or tools can write",
                                        owner))
    if exec_lines and owner is not None and hash_ok and not any(f.path == rel for f in findings):
        findings.append(Finding("info", "owned-exec-hook", rel, 0,
                                f"{exec_lines} startup line(s), installed by {owner} and unchanged", owner))
    return findings


def audit_site(site: Path, dpkg: dict[str, tuple[str, str]] | None = None,
               os_root: Path | None = None) -> list[Finding]:
    index = index_site(site, dpkg, os_root)
    findings: list[Finding] = []
    hooks = {p for pattern in ("*.pth", ".*.pth", "*.start", ".*.start") for p in site.glob(pattern)}
    for pth in sorted(hooks):
        if pth.is_file():
            for f in audit_pth(site, pth, index):
                f.path = str(site / f.path)
                findings.append(f)
    seen: set[tuple[str, str, int]] = set()
    unique = []
    for f in findings:
        key = (f.rule, f.path, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def is_site_dir(path: Path) -> bool:
    return path.name in SITE_DIR_NAMES or any(path.glob("*.pth")) or any(path.glob("*.start")) or any(path.glob("*.dist-info"))


def find_site_dirs(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    if is_site_dir(root):
        return [root]
    found = []
    base_depth = len(root.parts)
    for dirpath, dirnames, _ in os.walk(root):
        here = Path(dirpath)
        if len(here.parts) - base_depth >= MAX_WALK_DEPTH:
            dirnames[:] = []
            continue
        if here.name in SITE_DIR_NAMES:
            found.append(here)
            dirnames[:] = []
        else:
            dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git", "__pycache__")]
    return found


def default_site_dirs() -> list[Path]:
    """Common system, user and current-interpreter site dirs, without importing site."""
    home = Path.home()
    patterns = [
        f"{sys.prefix}/lib/python3*/site-packages", f"{sys.prefix}/Lib/site-packages",
        f"{sys.base_prefix}/lib/python3*/site-packages",
        "/usr/lib/python3*/site-packages", "/usr/lib/python3*/dist-packages",
        "/usr/local/lib/python3*/site-packages", "/usr/local/lib/python3*/dist-packages",
        "/usr/lib/python3/dist-packages", "/opt/homebrew/lib/python3*/site-packages",
        f"{home}/.local/lib/python3*/site-packages",
        f"{home}/Library/Python/3*/lib/python/site-packages",
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        patterns.append(f"{appdata}/Python/Python3*/site-packages")
    dirs = {Path(p).resolve() for pat in patterns for p in glob.glob(pat)}
    return sorted(d for d in dirs if d.is_dir())


def sha256_hex(path: str) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def load_baseline(path: Path) -> set[tuple[str, str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {(e["rule"], e["path"], e["sha256"]) for e in data.get("accepted", [])}


def baseline_entries(findings: list[Finding]) -> dict[str, list[dict[str, str]]]:
    entries = []
    for f in findings:
        digest = sha256_hex(f.path)
        if digest and f.severity != "info":
            entries.append({"rule": f.rule, "path": f.path, "sha256": digest})
    unique = {(e["rule"], e["path"]): e for e in entries}
    return {"accepted": sorted(unique.values(), key=lambda e: (e["path"], e["rule"]))}


def _display(path: str) -> str:
    cwd = os.getcwd()
    try:
        inside = os.path.commonpath([path, cwd]) == cwd
    except ValueError:
        inside = False
    return os.path.relpath(path, cwd) if inside else path


def render_text(findings: list[Finding], sites: list[Path]) -> str:
    lines = [f"Scanned {len(sites)} site directory(ies)."]
    for f in findings:
        shown = _display(f.path)
        where = f"{shown}:{f.line}" if f.line else shown
        owner = f" [{f.owner}]" if f.owner else ""
        lines.append(f"{f.severity.upper():6} {f.rule:22} {where}{owner}\n       {f.message}")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    lines.append("Summary: " + ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES)))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pth_hook_audit",
        description="Find .pth startup hooks in Python site-packages that run unowned, "
                    "modified or suspicious code. Run it as: python3 -I -S pth_hook_audit.py",
    )
    parser.add_argument("paths", nargs="*", type=Path,
                        help="site-packages dirs, venvs, images unpacked to disk, or any folder to search")
    parser.add_argument("--system", action="store_true",
                        help="also scan common system, user and current-interpreter site dirs")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument("--fail-on", choices=SEVERITIES[1:], default="medium",
                        help="exit 1 if a finding at this severity or higher is found (default: medium)")
    parser.add_argument("--show-info", action="store_true",
                        help="also list hooks that are owned and unchanged")
    parser.add_argument("--os-root", type=Path, default=Path("/"),
                        help="root whose var/lib/dpkg records Debian/Ubuntu package files "
                             "(set it to an unpacked image root; default: /)")
    parser.add_argument("--baseline", type=Path,
                        help="JSON of accepted findings; a finding is skipped only while the file's hash is unchanged")
    parser.add_argument("--write-baseline", type=Path,
                        help="write the current findings as a baseline and exit 0")
    args = parser.parse_args(argv)

    if not args.paths and not args.system:
        parser.error("give one or more paths, or --system")
    if not sys.flags.no_site:
        print("warning: run with 'python3 -I -S' so this interpreter does not run its own .pth hooks",
              file=sys.stderr)

    sites: list[Path] = []
    for root in args.paths:
        if not root.exists():
            print(f"error: {root} does not exist", file=sys.stderr)
            return 2
        sites.extend(find_site_dirs(root))
    if args.system:
        sites.extend(default_site_dirs())
    sites = list(dict.fromkeys(p.resolve() for p in sites))

    dpkg = load_dpkg(args.os_root)
    findings = [f for site in sites for f in audit_site(site, dpkg, args.os_root)]
    if args.write_baseline:
        args.write_baseline.write_text(json.dumps(baseline_entries(findings), indent=2) + "\n")
        print(f"wrote {args.write_baseline}", file=sys.stderr)
        return 0
    if args.baseline:
        try:
            accepted = load_baseline(args.baseline)
        except (OSError, ValueError, KeyError) as exc:
            print(f"error: cannot read baseline: {exc}", file=sys.stderr)
            return 2
        findings = [f for f in findings if (f.rule, f.path, sha256_hex(f.path) or "") not in accepted]
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (-rank[f.severity], f.path, f.line))
    shown = findings if args.show_info else [f for f in findings if f.severity != "info"]

    if args.json:
        print(json.dumps({"sites": [str(s) for s in sites],
                          "findings": [asdict(f) for f in shown]}, indent=2))
    else:
        print(render_text(shown, sites))
    threshold = rank[args.fail_on]
    return 1 if any(rank[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
