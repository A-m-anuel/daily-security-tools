#!/usr/bin/env python3
"""ci-log-decode: find secrets that were printed to CI logs in encoded form.

CI platforms mask a secret when its registered value appears in the log. A
value that was compressed, encoded, reversed or split across lines no longer
matches. This tool undoes those transformations first and then looks for
credentials. It works offline and never prints a secret value.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import json
import os
import re
import sys
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_INPUT = 200 * 1024 * 1024  # per log file, also after decompression
MAX_DECODED = 20 * 1024 * 1024  # per decoded blob
MAX_DEPTH = 5
MIN_TOKEN = 20
SEVERITIES = ("medium", "high", "critical")

# --------------------------------------------------------------------- rules

TOKEN_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})")),
    ("gitlab-token", re.compile(r"\bgl(?:pat|cbt|dt|rt|ptt)-[A-Za-z0-9_.-]{20,}")),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("pypi-token", re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}")),
    ("azure-storage-key", re.compile(r"\bAccountKey=[A-Za-z0-9+/]{86}==")),
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("age-secret-key", re.compile(r"\bAGE-SECRET-KEY-1[A-Z0-9]{50,}")),
]

# Only applied to decoded text: far too noisy on a raw log.
CONTENT_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("kubernetes-secret", re.compile(r"""["']?kind["']?\s*:\s*["']?Secret\b""")),
    ("kubeconfig-credential", re.compile(r"""["']?client-key-data["']?\s*:\s*["']?[A-Za-z0-9+/=]{20,}""")),
]

ASSIGNMENT = re.compile(
    r"""(?P<name>[A-Za-z0-9_.:-]{0,60}
         (?:SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_?KEY|API_?KEY|ACCESS_?KEY|CREDENTIALS?)
         [A-Za-z0-9_.-]{0,40})
        \\?["']?\s*[:=]\s*\\?["']?
        (?P<value>[^\s"'\\,}]{8,})""",
    re.IGNORECASE | re.VERBOSE,
)
MASKED = re.compile(r"^(?:\*{3,}|\[?MASKED\]?|\[?REDACTED\]?|<[^>]*>|\$\{?.*)", re.IGNORECASE)

# ---------------------------------------------------------- log line handling

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# GitHub: "2026-01-01T00:00:00.0000000Z msg"; GitLab adds a stream marker ("00O ").
TIMESTAMP = re.compile(r"^\ufeff?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (?:[0-9a-f]{2}[OE][ +])?")

TOKEN = re.compile(r"={0,2}[A-Za-z0-9+/_-]{%d,}={0,2}" % MIN_TOKEN)
SEPARATED = re.compile(r"(?<!\S)[!-~]([.,|: -])(?:[!-~]\1){10,}[!-~](?!\S)")
CHUNK = re.compile(
    r"^\s*(?P<prefix>[\w.#/\[\]()-]{1,40}(?:::|[:=|])\s*)?(?P<body>[A-Za-z0-9+/_-]+={0,2})\s*$"
)
MIN_CHUNK = 40
DIGEST_HEX = {32, 40, 64, 96, 128}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    end_line: int
    severity: str
    rule: str
    encoding: str
    detail: str


@dataclass
class Blob:
    """One candidate payload, possibly reassembled from several log lines."""

    start: int
    end: int
    parts: list[str]

    @property
    def text(self) -> str:
        return "".join(self.parts)


def clean_line(line: str) -> str:
    line = ANSI.sub("", line.rstrip("\r\n"))
    return TIMESTAMP.sub("", line, count=1)


def reassemble(lines: list[str]) -> list[Blob]:
    """Join payloads that were split over several lines.

    Lines sharing a prefix (digits ignored, so "part1:" and "part2:" match)
    may be interleaved with other output. Lines without one must be adjacent.
    A chunk shorter than the first, or one with padding, ends the payload.
    """
    done: list[Blob] = []
    open_blobs: dict[str, Blob] = {}
    in_public_pem = False
    for number, line in enumerate(lines, 1):
        if re.search(r"-----BEGIN (?:CERTIFICATE|PUBLIC KEY)", line):
            in_public_pem = True
        match = None if in_public_pem else CHUNK.match(line)
        if "-----END " in line:
            in_public_pem = False
        key = re.sub(r"\d+", "#", (match["prefix"] or "").strip()) if match else ""
        if not match or key:
            if "" in open_blobs:
                done.append(open_blobs.pop(""))
        if not match:
            continue
        body = match["body"]
        blob = open_blobs.get(key)
        if blob and len(body) > len(blob.parts[0]):  # fixed-size chunks never grow
            done.append(open_blobs.pop(key))
            blob = None
        if blob is None:
            if len(body) < MIN_CHUNK:
                continue
            blob = open_blobs[key] = Blob(number, number, [body])
        else:
            blob.parts.append(body)
            blob.end = number
        if body.endswith("=") or len(body) < len(blob.parts[0]):
            done.append(open_blobs.pop(key))
    done.extend(open_blobs.values())
    return [blob for blob in done if len(blob.parts) > 1]


# ------------------------------------------------------------------- decoding


def as_text(data: bytes) -> str | None:
    """Return text if the bytes look like text, else None."""
    if len(data) < 4:
        return None
    encoding = "utf-8"
    if data[1::2].count(0) > len(data) * 0.4:  # PowerShell style UTF-16LE
        encoding = "utf-16-le"
        data = data[: len(data) // 2 * 2]
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError as exc:
        if exc.start < len(data) - 3:  # allow a character cut off at the end
            return None
        text = data[: exc.start].decode(encoding)
    good = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return text if text and good / len(text) >= 0.95 else None


def decompress(data: bytes) -> tuple[str, bytes] | None:
    """Inflate gzip/zlib data. Truncated streams yield what is recoverable."""
    if data[:2] == b"\x1f\x8b":
        name, wbits = "gzip", 31
    elif data[:1] == b"\x78" and len(data) > 2 and int.from_bytes(data[:2], "big") % 31 == 0:
        name, wbits = "zlib", 15
    else:
        return None
    try:
        out = zlib.decompressobj(wbits).decompress(data, MAX_DECODED)
    except zlib.error:
        return None
    return (name, out) if out else None


def byte_decodings(token: str) -> Iterator[tuple[str, bytes]]:
    if len(token) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", token):
        yield "hex", bytes.fromhex(token)
    core = token.strip("=")
    if len(core) % 4 == 1:
        core = core[:-1]
    padded = core.replace("-", "+").replace("_", "/") + "=" * (-len(core) % 4)
    try:
        yield "base64", base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return


def decode_token(token: str) -> Iterator[tuple[str, str]]:
    """Yield (encoding chain, text) for every readable interpretation."""
    for label, candidate in (("", token), ("reversed+", token[::-1])):
        for name, data in byte_decodings(candidate):
            chain = label + name
            for _ in range(MAX_DEPTH):
                inflated = decompress(data)
                if inflated is None:
                    break
                chain, data = f"{chain}+{inflated[0]}", inflated[1]
            text = as_text(data)
            if text is not None:
                yield chain, text


# ------------------------------------------------------------------- scanning


def match_rules(text: str, decoded: bool, known: dict[str, str]) -> Iterator[tuple[str, str]]:
    """Yield (rule, detail). Details never contain any part of a value."""
    for name, value in known.items():
        if value in text:
            yield "known-secret", f"value of ${name}"
    for rule, pattern in TOKEN_RULES + (CONTENT_RULES if decoded else []):
        hits = len(pattern.findall(text))
        if hits:
            yield rule, f"{hits} match(es)"
    if decoded:
        names = {
            m["name"].strip(".:-")
            for m in ASSIGNMENT.finditer(text)
            if not MASKED.match(m["value"])
        }
        if names:
            shown = sorted(names)[:8]
            more = f" and {len(names) - 8} more" if len(names) > 8 else ""
            yield "credential-assignment", "names: " + ", ".join(shown) + more


def inspect(
    text: str, chain: str, known: dict[str, str], depth: int = 0
) -> Iterator[tuple[str, str, str]]:
    """Match rules on text, then on everything that can be decoded from it."""
    for rule, detail in match_rules(text, bool(chain), known):
        yield chain, rule, detail
    if depth >= MAX_DEPTH:
        return
    prefix = f"{chain}+" if chain else ""
    if not chain:
        # Reversed or character-separated text is only tried on raw log lines.
        for rule, detail in match_rules(text[::-1], False, known):
            yield "reversed", rule, detail
        for match in SEPARATED.finditer(text):
            joined = match[0][::2]
            yield from inspect(joined, "separated", known, depth + 1)
    for match in TOKEN.finditer(text):
        for name, decoded in decode_token(match[0]):
            yield from inspect(decoded, prefix + name, known, depth + 1)


def severity_of(chain: str) -> str:
    # An encoded credential is rarely an accident; a plain one often is.
    return "critical" if chain else "high"


def scan_text(source: str, content: str, known: dict[str, str], min_blob: int = 1024) -> list[Finding]:
    lines = [clean_line(line) for line in content.split("\n")]
    findings: dict[tuple[int, str, str, str], Finding] = {}
    consumed: set[int] = set()

    def add(start: int, end: int, hits: Iterator[tuple[str, str, str]]) -> bool:
        found = False
        for chain, rule, detail in hits:
            found = True
            findings.setdefault(
                (start, rule, chain, detail),
                Finding(source, start, end, severity_of(chain), rule, chain or "plaintext", detail),
            )
        return found

    for blob in reassemble(lines):
        # The last line may be unrelated output that merely looks like a chunk.
        for parts in (blob.parts, blob.parts[:-1]):
            joined = "".join(parts)
            if any(True for _ in decode_token(joined)):
                add(blob.start, blob.end, inspect(joined, "", known))
                consumed.update(range(blob.start, blob.end + 1))
                break
        else:
            digests = all(
                len(p) in DIGEST_HEX and re.fullmatch(r"[0-9a-fA-F]+", p) for p in blob.parts
            )
            paths = all(p.startswith("/") for p in blob.parts)
            if len(blob.text) >= min_blob and not digests and not paths:
                detail = f"{len(blob.text)} characters over {len(blob.parts)} lines, could not be decoded"
                findings[(blob.start, "opaque-blob", "", "")] = Finding(
                    source, blob.start, blob.end, "medium", "opaque-blob", "unknown", detail
                )
                # Keep scanning its lines: a chunk may be readable by itself.

    for number, line in enumerate(lines, 1):
        if number in consumed or not line:
            continue
        found = add(number, number, inspect(line, "", known))
        if not found:
            for match in TOKEN.finditer(line):
                covered = any(
                    f.rule == "opaque-blob" and f.line <= number <= f.end_line
                    for f in findings.values()
                )
                if len(match[0]) >= min_blob and not covered and not any(decode_token(match[0])):
                    detail = f"{len(match[0])} character token, could not be decoded"
                    findings[(number, "opaque-blob", "", "")] = Finding(
                        source, number, number, "medium", "opaque-blob", "unknown", detail
                    )
    return sorted(findings.values(), key=lambda f: (f.line, f.rule, f.encoding))


# ------------------------------------------------------------------ input, CLI


def read_limited(stream, name: str) -> str:
    data = stream.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError(f"{name}: larger than {MAX_INPUT // 1024**2} MiB")
    return data.decode("utf-8", errors="replace")


def load(path: str) -> Iterator[tuple[str, str]]:
    """Yield (name, content) for a file, directory, .zip, .gz or '-' (stdin)."""
    if path == "-":
        yield "stdin", read_limited(sys.stdin.buffer, "stdin")
        return
    target = Path(path)
    if target.is_dir():
        for child in sorted(p for p in target.rglob("*") if p.is_file() and not p.is_symlink()):
            yield from load(str(child))
    elif target.suffix == ".zip":  # format of the GitHub "Download log archive" button
        with zipfile.ZipFile(target) as archive:
            for info in archive.infolist():
                if not info.is_dir():
                    with archive.open(info) as stream:
                        yield f"{path}!{info.filename}", read_limited(stream, info.filename)
    elif target.suffix == ".gz":
        with gzip.open(target) as stream:
            yield path, read_limited(stream, path)
    else:
        with target.open("rb") as stream:
            yield path, read_limited(stream, path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ci_log_decode.py",
        description="Find secrets printed to CI logs in encoded form. Never prints secret values.",
        epilog="Exit codes: 0 = nothing at or above --fail-on, 1 = findings, 2 = error.",
    )
    parser.add_argument("paths", nargs="+", help="log file, directory, .zip, .gz, or - for stdin")
    parser.add_argument(
        "--env", action="append", default=[], metavar="NAME",
        help="also search for the value of this environment variable (repeatable)",
    )
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high", help="default: high")
    parser.add_argument(
        "--min-blob", type=int, default=1024, metavar="N",
        help="report undecodable blobs of at least N characters (default: 1024)",
    )
    parser.add_argument("--json", action="store_true", help="write JSON to stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    known: dict[str, str] = {}
    for name in args.env:
        value = os.environ.get(name, "").strip()
        if len(value) < 8:
            print(f"error: ${name} is unset or shorter than 8 characters", file=sys.stderr)
            return 2
        known[name] = value

    findings: list[Finding] = []
    scanned = 0
    try:
        for path in args.paths:
            for source, content in load(path):
                scanned += 1
                findings += scan_text(source, content, known, args.min_blob)
    except (OSError, EOFError, ValueError, RuntimeError, zipfile.BadZipFile, zlib.error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not scanned:
        print("error: no log files found", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({"scanned": scanned, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            where = f"{f.line}-{f.end_line}" if f.end_line != f.line else str(f.line)
            print(f"{f.severity.upper():8} {f.source}:{where}  {f.rule}  [{f.encoding}]  {f.detail}")
        print(f"{scanned} log(s) scanned, {len(findings)} finding(s)")
    threshold = SEVERITIES.index(args.fail_on)
    return int(any(SEVERITIES.index(f.severity) >= threshold for f in findings))


if __name__ == "__main__":
    sys.exit(main())
