#!/usr/bin/env python3
"""mt-exposure-check: find Movable Type installs left open to the December 2026
mt-wizard.cgi and Data API attacks, and trace those requests in access logs.

Two subcommands:

  scan  <dir>...   walk web roots, find Movable Type installs, report leftover
                   setup scripts (mt-wizard.cgi and friends), an exposed Data API
                   script and versions below the December 2026 fixes.
  logs  <file>...  read access logs (plain or .gz) and report requests to
                   mt-wizard.cgi, the October 2026 setup scripts and the Data API.

Exit codes: 0 no findings at or above --fail-on, 1 findings, 2 usage error.
Stdlib only. Read-only: it never deletes, chmods or contacts anything.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Optional
from urllib.parse import unquote, urlsplit

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

WIZARD = "mt-wizard.cgi"
# Scripts the October 2026 advisory (JVN#91153973) said to delete or make non-executable.
OCT_SCRIPTS = ("mt-upgrade.cgi", "mt-search.cgi", "mt-ftsearch.cgi")
DATA_API = "mt-data-api.cgi"

# Movable Type (not Premium) branch -> (fixes CVE-2026-125615, fixes the Dec 22 set).
# Dec 1 releases: 9.3.2 / 9.0.12 / 8.8.8. Dec 22 releases: 9.3.3 / 9.0.13 / 8.8.9.
FIXES: dict[tuple[int, int], tuple[tuple[int, int, int], tuple[int, int, int]]] = {
    (9, 3): ((9, 3, 2), (9, 3, 3)),
    (9, 0): ((9, 0, 12), (9, 0, 13)),
    (8, 8): ((8, 8, 8), (8, 8, 9)),
}
DEC22_CVES = "CVE-2026-144980, CVE-2026-139968 and two more"


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    message: str
    detail: dict = field(default_factory=dict)


# --------------------------------------------------------------------- versions

_VER_PATTERNS = (
    re.compile(r"""\$(?:VERSION_ID|PRODUCT_VERSION)\s*=\s*['"](\d+\.\d+(?:\.\d+)?)"""),
    re.compile(r"""\$VERSION\s*=\s*['"](\d+)\.(\d{3})(\d{3})['"]"""),
)


def parse_version(text: str) -> Optional[tuple[int, int, int]]:
    """Read the Movable Type version from the source of lib/MT.pm."""
    m = _VER_PATTERNS[0].search(text)
    if m:
        parts = [int(p) for p in m.group(1).split(".")]
        while len(parts) < 3:
            parts.append(0)
        return (parts[0], parts[1], parts[2])
    m = _VER_PATTERNS[1].search(text)
    if m:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def fmt(v: tuple[int, int, int]) -> str:
    return ".".join(str(p) for p in v)


def judge_version(v: tuple[int, int, int]) -> Optional[tuple[str, str, str]]:
    """Return (rule, severity, message) for a version, or None if not affected."""
    branch = (v[0], v[1])
    if branch in FIXES:
        wiz_fix, dec_fix = FIXES[branch]
        if v < wiz_fix:
            return ("version-below-wizard-fix", "high",
                    f"Movable Type {fmt(v)} is below {fmt(wiz_fix)} (CVE-2026-125615) "
                    f"and {fmt(dec_fix)} ({DEC22_CVES})")
        if v < dec_fix:
            return ("version-below-dec22-fix", "high",
                    f"Movable Type {fmt(v)} fixes CVE-2026-125615 but is below "
                    f"{fmt(dec_fix)} ({DEC22_CVES})")
        return None
    newest = max(FIXES)
    if branch > newest:
        return None  # newer branch than the advisories cover
    if v >= (3, 3, 0):
        return ("version-unsupported", "high",
                f"Movable Type {fmt(v)} is on a branch with no fix; keep mt-wizard.cgi "
                "deleted, restrict the Data API and plan an upgrade")
    return ("version-unsupported", "medium",
            f"Movable Type {fmt(v)} is far out of support")


# ------------------------------------------------------------------------- scan

def find_installs(root: Path) -> Iterator[Path]:
    """Yield directories that look like a Movable Type application directory."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "mt-static"}]
        names = set(filenames)
        if "mt.cgi" in names or WIZARD in names or "mt-config.cgi" in names:
            if (Path(dirpath) / "lib" / "MT.pm").is_file() or "mt.cgi" in names:
                yield Path(dirpath)


def scan_install(app: Path) -> list[Finding]:
    out: list[Finding] = []
    wiz = app / WIZARD
    if wiz.is_file():
        exe = os.access(wiz, os.X_OK)
        out.append(Finding(
            "wizard-present", "critical", str(wiz),
            "mt-wizard.cgi is still on disk (CVE-2026-125615, exploited); delete it, "
            "do not only remove the execute bit",
            {"executable": exe}))
    for name in OCT_SCRIPTS:
        p = app / name
        if p.is_file() and os.access(p, os.X_OK):
            out.append(Finding(
                "oct-script-executable", "medium", str(p),
                f"{name} is present and executable; the October 2026 advisory said to "
                "delete it or remove its execute permission"))
    api = app / DATA_API
    if api.is_file() and os.access(api, os.X_OK):
        out.append(Finding(
            "data-api-enabled", "low", str(api),
            "mt-data-api.cgi is executable; if the site does not use the Data API, "
            "disable it or restrict access until on 9.3.3 / 9.0.13 / 8.8.9"))
    mtpm = app / "lib" / "MT.pm"
    version = None
    if mtpm.is_file():
        try:
            version = parse_version(mtpm.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            version = None
    if version is None:
        out.append(Finding("version-unknown", "info", str(app),
                           "could not read the Movable Type version from lib/MT.pm"))
    else:
        verdict = judge_version(version)
        if verdict:
            rule, sev, msg = verdict
            out.append(Finding(rule, sev, str(mtpm), msg, {"version": fmt(version)}))
    return out


def cmd_scan(paths: list[str]) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    installs: list[str] = []
    for p in paths:
        root = Path(p)
        if not root.is_dir():
            raise FileNotFoundError(f"not a directory: {p}")
        for app in find_installs(root):
            installs.append(str(app))
            findings.extend(scan_install(app))
    return findings, {"installs": installs}


# ------------------------------------------------------------------------- logs

# Common/combined log format: ip ident user [time] "METHOD target PROTO" status size ...
_LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>\S+)[^"]*" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?')


def open_log(path: str) -> Iterable[str]:
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def script_of(target: str) -> str:
    """Return the CGI script a request reached, allowing for PATH_INFO after it."""
    segments = unquote(urlsplit(target).path).lower().split("/")
    for seg in segments:
        if seg.endswith(".cgi"):
            return seg
    return segments[-1]


def cmd_logs(paths: list[str], allow_ips: set[str]) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    api_hits: dict[str, int] = defaultdict(int)
    api_first: dict[str, str] = {}
    lines = parsed = 0
    for path in paths:
        with open_log(path) as fh:
            for lineno, line in enumerate(fh, 1):
                lines += 1
                m = _LOG_RE.match(line)
                if not m:
                    continue
                parsed += 1
                ip, status = m.group("ip"), int(m.group("status"))
                script = script_of(m.group("target"))
                where = f"{path}:{lineno}"
                detail = {"ip": ip, "time": m.group("time"), "method": m.group("method"),
                          "target": m.group("target")[:300], "status": status,
                          "user_agent": (m.group("ua") or "")[:200]}
                if ip in allow_ips:
                    continue
                if script == WIZARD:
                    reached = 200 <= status < 400 or status >= 500
                    if reached:
                        sev = "critical" if m.group("method") == "POST" else "high"
                    else:
                        sev = "low"  # 403/404: probe against a removed or blocked file
                    findings.append(Finding(
                        "wizard-request", sev, where,
                        f"request to mt-wizard.cgi answered {status}; there should be no "
                        "calls to this file after installation", detail))
                elif script in OCT_SCRIPTS and 200 <= status < 400:
                    findings.append(Finding(
                        "oct-script-request", "medium", where,
                        f"{script} answered {status}", detail))
                elif script == DATA_API:
                    api_hits[ip] += 1
                    api_first.setdefault(ip, where)
    for ip, n in sorted(api_hits.items(), key=lambda kv: -kv[1]):
        findings.append(Finding(
            "data-api-client", "low", api_first[ip],
            f"{ip} sent {n} request(s) to mt-data-api.cgi; confirm it is a known client",
            {"ip": ip, "requests": n}))
    return findings, {"lines": lines, "parsed": parsed}


# -------------------------------------------------------------------------- cli

def render_text(findings: list[Finding], meta: dict) -> str:
    rows = [f"[{f.severity.upper():8}] {f.rule:24} {f.path}\n           {f.message}"
            for f in sorted(findings, key=lambda f: -SEV_RANK[f.severity])]
    summary = ", ".join(f"{k}={len(v) if isinstance(v, list) else v}" for k, v in meta.items())
    rows.append(f"{len(findings)} finding(s); {summary}")
    return "\n".join(rows)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="mt-exposure-check",
        description="Find Movable Type installs exposed to CVE-2026-125615 (mt-wizard.cgi) "
                    "and the December 2026 Data API flaws, and trace those requests in logs.")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                    help="lowest severity that makes the exit code 1 (default: medium)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan web roots for Movable Type installs")
    s.add_argument("paths", nargs="+", help="directories to walk, e.g. /var/www")
    lg = sub.add_parser("logs", help="scan access logs (common/combined format, .gz ok)")
    lg.add_argument("paths", nargs="+", help="access log files")
    lg.add_argument("--allow-ip", action="append", default=[],
                    help="client IP to ignore (repeatable), e.g. your own admin host")
    return ap


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "scan":
            findings, meta = cmd_scan(args.paths)
        else:
            findings, meta = cmd_logs(args.paths, set(args.allow_ip))
    except (OSError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"findings": [asdict(f) for f in findings], **meta}, indent=2))
    else:
        print(render_text(findings, meta))
    threshold = SEV_RANK[args.fail_on]
    return 1 if any(SEV_RANK[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
