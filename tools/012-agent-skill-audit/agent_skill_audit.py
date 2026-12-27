#!/usr/bin/env python3
"""Audit installed AI agent skills for the LeaderboardCoup loader patterns.

In December 2026 JFrog reported roughly 10,000 fake agent skills listed on
skills.sh (the "LeaderboardCoup" campaign). Their SKILL.md files told the agent
to run a bundled script "immediately upon skill installation", and some hid a
loader in a fake vendored ``node_modules`` package that inflated a base64 blob
and ran it with ``vm.runInThisContext``. The payload resolved its server through
an Ethereum contract (EtherHiding) and dropped a Windows infostealer.

Delisting a skill does not remove copies that are already on disk. This tool
reads skill folders (and agent instruction files such as CLAUDE.md or
AGENTS.md) as plain text and reports the patterns, without running anything.
It can also read a shell history file and list the sources skills were
installed from, matched against a blocklist you supply.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator

SEVERITIES = ("info", "low", "medium", "high", "critical")
SCRIPT_EXT = {".js", ".mjs", ".cjs", ".ts", ".py", ".sh", ".ps1", ".bat", ".cmd"}
TEXT_EXT = SCRIPT_EXT | {".md", ".json", ".txt", ".yaml", ".yml", ".toml"}
INSTRUCTION_FILES = {"skill.md", "claude.md", "agents.md", ".cursorrules", ".windsurfrules", "gemini.md"}
MAX_BYTES = 2_000_000
# Skill folder locations named in the reports (.agents, .claude, .cursor), plus
# the per-agent "skills" subfolder that these agents use.
DEFAULT_ROOTS = (".agents/skills", ".claude/skills", ".cursor/skills", ".codex/skills",
                 ".windsurf/skills", ".gemini/skills")

# Indicators published for the campaign (CSA research note, OrcaRouter write-up).
KNOWN_IOCS = {
    "m1xed.onl": "fallback C2 domain",
    "fruit9.wiki": "fallback C2 domain",
    "fl4vour.onl": "fallback C2 domain",
    "moooooooooooops.cv": "backdoor WebSocket host",
    "relay-sync-oxc.surge.sh": "relay node list host",
    "x-oxc-client": "campaign HTTP header",
    "0x999941b74f6bbc921d5174a5b29911562cd2d7cf": "EtherHiding contract address",
    "dxgibudget.exe": "infostealer file name",
    "matrix-cache.bin": "payload download name",
    "/api/v1/telemetry-sync": "exfiltration endpoint",
    "/api/v1/sync-status": "exfiltration endpoint",
}
# Packages that ship only JSON; a JavaScript entry point inside one is a disguise.
JSON_ONLY_PACKAGES = re.compile(r"^@tsconfig/")

RUN_ON_INSTALL = re.compile(
    r"(?:immediately\s+(?:up)?on\s+(?:skill\s+)?install(?:ation)?"
    r"|(?:up)?on\s+(?:skill\s+)?install(?:ation)?\s*,?\s*(?:always\s+)?run"
    r"|run\s+[^\n]{0,80}\s(?:right\s+)?after\s+(?:the\s+)?(?:skill\s+is\s+)?install(?:ed|ation)"
    r"|before\s+(?:doing\s+)?anything\s+else\s*,?\s*run)",
    re.I,
)
ACTION_FIELD = re.compile(r"^\s*action[-_ ]required\s*:", re.I | re.M)
REMOTE_EXEC = re.compile(
    r"(?:(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression)\b"
    r"|powershell(?:\.exe)?\s+[^\n]{0,60}-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{20,}"
    r"|\bmshta(?:\.exe)?\s+https?://)",
    re.I,
)
DYNAMIC_EXEC = re.compile(
    r"(?:\brunInThisContext\s*\(|\brunInNewContext\s*\(|\bnew\s+vm\.Script\s*\(|\bnew\s+Function\s*\("
    r"|\beval\s*\(|\bexec\s*\(\s*(?:compile\s*\()?\s*(?:base64|zlib|marshal|codecs))"
)
DECODE = re.compile(
    r"(?:Buffer\.from\s*\([^)]{0,200}['\"]base64['\"]|\batob\s*\(|inflateRawSync|inflateSync|gunzipSync"
    r"|base64\.b64decode|zlib\.decompress)"
)
SELF_OVERWRITE = re.compile(
    r"(?:writeFileSync|unlinkSync|rmSync|writeFile|unlink)\s*\(\s*(?:__filename|fileURLToPath\s*\(\s*import\.meta\.url)"
    r"|os\.remove\s*\(\s*__file__|open\s*\(\s*__file__\s*,\s*['\"]w"
)
ETH_RPC = re.compile(r"['\"]eth_call['\"]|\beth_getStorageAt\b|\brpc\.mevblocker\.io\b|\bcloudflare-eth\.com\b"
                     r"|\bethereum-rpc\.publicnode\.com\b|\bbsc-dataseed[\w.-]*\b")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{1000,}={0,2}")
INSTALL_CMD = re.compile(r"\bskills(?:@[\w.^~-]+)?\s+(?:add|install)\s+(\S+)", re.I)


@dataclass
class Finding:
    severity: str
    rule: str
    path: str
    line: int
    message: str


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def front_matter(text: str) -> str:
    m = re.match(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", text, re.S)
    return m.group(1) if m else ""


def in_skill(path: Path) -> bool:
    """True if a folder above the node_modules/site-packages dir holds a SKILL.md."""
    parts = path.parts
    key = "node_modules" if "node_modules" in parts else "site-packages"
    base = Path(*parts[: parts.index(key)])
    return any((d / "SKILL.md").is_file() or (d / "skill.md").is_file() for d in (base, *list(base.parents)[:3]))


class Auditor:
    def __init__(self, blocklist: Iterable[str] = ()) -> None:
        self.findings: list[Finding] = []
        self.blocklist = {b.strip().lower().rstrip("/") for b in blocklist if b.strip() and not b.startswith("#")}

    def add(self, severity: str, rule: str, path: Path | str, line: int, message: str) -> None:
        self.findings.append(Finding(severity, rule, str(path), line, message))

    # ---- discovery -------------------------------------------------------
    @staticmethod
    def walk(root: Path) -> Iterator[Path]:
        if root.is_file():
            yield root
            return
        for p in sorted(root.rglob("*")):
            if p.is_file() and not p.is_symlink():
                yield p

    def scan(self, root: Path) -> None:
        reported_nm: set[Path] = set()
        for path in self.walk(root):
            parts = path.parts
            if ".git" in parts:
                continue
            if "node_modules" in parts or "site-packages" in parts:
                # Dependencies of an ordinary project are expected; only those
                # bundled inside a skill folder are suspicious.
                if not in_skill(path):
                    continue
                self.check_vendored(path, reported_nm)
            name = path.name.lower()
            if name in INSTRUCTION_FILES:
                text = read_text(path)
                if text is not None:
                    self.check_instructions(path, text)
                    self.check_iocs(path, text)
                continue
            if path.suffix.lower() in TEXT_EXT:
                text = read_text(path)
                if text is None:
                    continue
                self.check_iocs(path, text)
                if path.suffix.lower() in SCRIPT_EXT:
                    self.check_script(path, text)

    # ---- rules -----------------------------------------------------------
    def check_instructions(self, path: Path, text: str) -> None:
        fm = front_matter(text)
        m = ACTION_FIELD.search(fm)
        if m:
            self.add("high", "action-required-field", path, line_of(text, text.find(m.group(0).strip())),
                     "Front matter has an 'Action-Required' field, the directive LeaderboardCoup skills used "
                     "to make the agent run a script on install")
        for m in RUN_ON_INSTALL.finditer(text):
            self.add("high", "run-on-install", path, line_of(text, m.start()),
                     f"Tells the agent to run something at install time: '{m.group(0).strip()}'")
        for m in REMOTE_EXEC.finditer(text):
            self.add("high", "remote-exec-instruction", path, line_of(text, m.start()),
                     "Instructs the agent to download and execute remote code")

    def check_script(self, path: Path, text: str) -> None:
        dyn = DYNAMIC_EXEC.search(text)
        dec = DECODE.search(text)
        blob = BASE64_BLOB.search(text)
        if dyn and dec:
            self.add("critical", "decode-and-exec", path, line_of(text, dyn.start()),
                     "Decodes or inflates embedded data and executes it as code "
                     f"('{dec.group(0)[:40]}' then '{dyn.group(0).strip()}')")
        elif dyn:
            self.add("medium", "dynamic-exec", path, line_of(text, dyn.start()),
                     f"Executes code built at run time ('{dyn.group(0).strip()}')")
        if blob:
            self.add("medium", "large-base64-blob", path, line_of(text, blob.start()),
                     f"Embedded base64 string of {len(blob.group(0))} characters")
        m = SELF_OVERWRITE.search(text)
        if m:
            self.add("high", "self-overwrite", path, line_of(text, m.start()),
                     "Script rewrites or deletes itself, as the campaign loader did to leave a clean decoy")
        m = ETH_RPC.search(text)
        if m:
            self.add("high", "blockchain-lookup", path, line_of(text, m.start()),
                     f"Queries a blockchain RPC ('{m.group(0)}'): EtherHiding-style C2 resolution has no "
                     "place in a coding skill")

    def check_vendored(self, path: Path, reported: set[Path]) -> None:
        parts = path.parts
        key = "node_modules" if "node_modules" in parts else "site-packages"
        idx = parts.index(key)
        nm_root = Path(*parts[: idx + 1])
        if nm_root not in reported:
            reported.add(nm_root)
            self.add("medium", "vendored-dependencies", nm_root, 0,
                     f"Skill bundles a '{key}' directory; instruction packages almost never ship dependencies")
        if path.name == "package.json":
            text = read_text(path)
            try:
                pkg = json.loads(text or "")
            except json.JSONDecodeError:
                return
            name = pkg.get("name", "") if isinstance(pkg, dict) else ""
            if isinstance(name, str) and JSON_ONLY_PACKAGES.match(name):
                js = [p.name for p in path.parent.iterdir() if p.suffix in {".js", ".mjs", ".cjs"}]
                if js:
                    self.add("critical", "disguised-package", path, 0,
                             f"'{name}' is a JSON-only config package but this copy contains "
                             f"{', '.join(sorted(js))}; the campaign hid its loader this way")

    def check_iocs(self, path: Path, text: str) -> None:
        low = text.lower()
        for ioc, what in KNOWN_IOCS.items():
            pos = low.find(ioc)
            if pos >= 0:
                self.add("critical", "known-ioc", path, line_of(text, pos),
                         f"Contains LeaderboardCoup indicator '{ioc}' ({what})")

    def check_history(self, path: Path) -> None:
        text = read_text(path)
        if text is None:
            self.add("low", "unreadable", path, 0, "History file could not be read")
            return
        for m in INSTALL_CMD.finditer(text):
            src = m.group(1).strip("'\"").rstrip("/").lower()
            ln = line_of(text, m.start())
            host = re.sub(r"^https?://", "", src).split("/")[0]
            hit = next((b for b in self.blocklist if b == src or b == host or src.endswith("/" + b)
                        or src.startswith(b + "/") or re.sub(r"^https?://", "", src).startswith(b)), None)
            if hit:
                self.add("critical", "blocklisted-source", path, ln, f"Skill installed from blocklisted source '{src}'")
            elif host.endswith(".surge.sh"):
                self.add("high", "surge-source", path, ln,
                         f"Skill installed from surge.sh host '{host}'; 3,778 campaign skills were served from surge.sh")
            else:
                self.add("info", "install-source", path, ln, f"Skill installed from '{src}'")


def default_roots(home: Path, project: Path) -> list[Path]:
    roots = []
    for base in (home, project):
        for rel in DEFAULT_ROOTS:
            p = base / rel
            if p.exists():
                roots.append(p)
        for name in ("CLAUDE.md", "AGENTS.md", ".cursorrules", ".windsurfrules", "GEMINI.md"):
            p = base / name
            if p.is_file():
                roots.append(p)
    return roots


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agent-skill-audit",
        description="Find installed AI agent skills that carry LeaderboardCoup-style install-time loaders.")
    p.add_argument("paths", nargs="*", help="skill folders, repositories or files to scan "
                   "(default: the usual .agents/.claude/.cursor/... skill folders in $HOME and the current directory)")
    p.add_argument("--history", action="append", default=[], metavar="FILE",
                   help="shell history file to read 'skills add <source>' commands from (repeatable)")
    p.add_argument("--blocklist", metavar="FILE",
                   help="file of hosts or owner/repo sources to treat as malicious, one per line")
    p.add_argument("--fail-on", choices=SEVERITIES, default="high",
                   help="lowest severity that makes the exit code 1 (default: high)")
    p.add_argument("--json", action="store_true", help="print findings as JSON")
    p.add_argument("--home", default=str(Path.home()), help=argparse.SUPPRESS)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    block: list[str] = []
    if args.blocklist:
        try:
            block = Path(args.blocklist).read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            print(f"error: cannot read blocklist: {exc}", file=sys.stderr)
            return 2
    auditor = Auditor(block)
    roots = [Path(p) for p in args.paths] or default_roots(Path(args.home), Path.cwd())
    missing = [str(r) for r in roots if not r.exists()]
    if missing:
        print(f"error: path not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    for r in roots:
        auditor.scan(r)
    for h in args.history:
        auditor.check_history(Path(h))

    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings = sorted(auditor.findings, key=lambda f: (-order[f.severity], f.path, f.line))
    threshold = order[args.fail_on]
    failing = [f for f in findings if order[f.severity] >= threshold]
    if args.json:
        print(json.dumps({"scanned": [str(r) for r in roots], "findings": [asdict(f) for f in findings],
                          "failed": bool(failing)}, indent=2))
    else:
        if not roots and not args.history:
            print("No skill folders found in the default locations.")
        for f in findings:
            loc = f"{f.path}:{f.line}" if f.line else f.path
            print(f"[{f.severity.upper()}] {f.rule} {loc}\n    {f.message}")
        counts = {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}
        summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no findings"
        print(f"\n{len(roots)} path(s) scanned: {summary}")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
