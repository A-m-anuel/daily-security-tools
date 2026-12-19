#!/usr/bin/env python3
"""Find TLS chains that Chrome will reject because a CA in them has a P-256 key.

Reads PEM or DER files, saved `openssl s_client -showcerts` output and exported
Kubernetes TLS secrets. Works offline and never opens a connection.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
import warnings
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEADLINE = datetime(2027, 3, 15, tzinfo=timezone.utc)
NEW_MAX_DAYS = 100
SEVERITIES = ("low", "medium", "high", "critical")
SUFFIXES = {".pem", ".crt", ".cer", ".der", ".txt", ".json"}
PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
MAX_PATH = 8


class InputError(Exception):
    """The input cannot be read or holds no certificate."""


@dataclass
class Source:
    name: str
    certs: list[x509.Certificate]


@dataclass(frozen=True)
class CaKey:
    """The key of one CA in a path, read from its certificate or from a signature it made."""

    name: str
    key: str
    weak: bool
    inferred: bool

    def __str__(self) -> str:
        return f"{self.name} ({self.key}{', inferred from its signature' if self.inferred else ''})"


@dataclass
class ChainPath:
    cas: list[CaKey]
    complete: bool
    private: bool

    @property
    def weak(self) -> list[CaKey]:
        return [ca for ca in self.cas if ca.weak]


@dataclass
class Finding:
    rule: str
    severity: str
    source: str
    subject: str
    expires: str
    message: str
    path: list[str] = field(default_factory=list)


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checked: int = 0


# --- reading certificates -------------------------------------------------


def display(name: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME, NameOID.ORGANIZATION_NAME):
        if values := name.get_attributes_for_oid(oid):
            return clean(str(values[0].value))
    return clean(name.rfc4514_string()) or "(empty name)"


def clean(text: str) -> str:
    """Certificate names are untrusted: keep control characters out of logs."""
    return "".join(c if c.isprintable() else "?" for c in text)


def leaf_name(cert: x509.Certificate) -> str:
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if names := sans.get_values_for_type(x509.DNSName):
            return clean(names[0])
    except (x509.ExtensionNotFound, ValueError):
        pass
    return display(cert.subject)


def parse_certs(data: bytes, name: str) -> list[x509.Certificate]:
    """Return the distinct certificates in data. Private keys in the file are ignored."""
    blocks = PEM_RE.findall(data)
    try:
        with warnings.catch_warnings():
            # Old roots with odd serial numbers are still valid input here.
            warnings.simplefilter("ignore")
            if blocks:
                certs = [x509.load_pem_x509_certificate(block) for block in blocks]
            elif data[:1] == b"\x30":
                certs = [x509.load_der_x509_certificate(data)]
            else:
                return []
        return list(dict.fromkeys(certs))
    except ValueError as exc:
        raise InputError(f"{name}: invalid certificate: {exc}") from exc


def secret_sources(doc: Any, name: str) -> Iterator[Source]:
    """Yield one source per Kubernetes object that has a `tls.crt`."""
    items = doc.get("items", [doc]) if isinstance(doc, dict) else doc
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("data"), dict):
            continue
        encoded = item["data"].get("tls.crt")
        if not encoded:
            continue
        meta = item.get("metadata") or {}
        label = clean(f"{name}:{meta.get('namespace', 'default')}/{meta.get('name', '?')}")
        try:
            pem = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError, TypeError) as exc:
            raise InputError(f"{label}: tls.crt is not valid base64") from exc
        yield Source(label, parse_certs(pem, label))


def load(data: bytes, name: str) -> list[Source]:
    if data.lstrip()[:1] in (b"{", b"["):
        try:
            return [s for s in secret_sources(json.loads(data), name) if s.certs]
        except ValueError as exc:
            raise InputError(f"{name}: invalid JSON: {exc}") from exc
    certs = parse_certs(data, name)
    return [Source(name, certs)] if certs else []


def read_inputs(paths: list[str], report: Report) -> list[Source]:
    sources: list[Source] = []
    for arg in paths:
        if arg == "-":
            found = load(sys.stdin.buffer.read(), "stdin")
            if not found:
                raise InputError("stdin: no certificate found")
            sources += found
            continue
        root = Path(arg)
        is_dir = root.is_dir()
        files = sorted(p for p in root.rglob("*") if p.suffix.lower() in SUFFIXES and p.is_file()) if is_dir else [root]
        before = len(sources)
        for file in files:
            try:
                sources += load(file.read_bytes(), str(file))
            except (OSError, InputError) as exc:
                if not is_dir:
                    raise InputError(str(exc)) from exc
                report.warnings.append(f"skipped {exc}")
        if len(sources) == before:
            raise InputError(f"{arg}: no certificate found")
    return sources


# --- keys and paths -------------------------------------------------------


def is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
    except x509.ExtensionNotFound:
        # Version 1 roots have no extensions at all.
        return cert.version == x509.Version.v1 and cert.issuer == cert.subject


def own_key(cert: x509.Certificate) -> CaKey:
    name = display(cert.subject)
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return CaKey(name, "unknown key type", False, False)
    if isinstance(key, ec.EllipticCurvePublicKey):
        weak = isinstance(key.curve, ec.SECP256R1)
        return CaKey(name, "ECDSA P-256" if weak else f"ECDSA {key.curve.name}", weak, False)
    if isinstance(key, rsa.RSAPublicKey):
        return CaKey(name, f"RSA {key.key_size}", False, False)
    return CaKey(name, type(key).__name__.strip("_"), False, False)


def signer_key(cert: x509.Certificate) -> CaKey:
    """Work out the issuer's key type from the signature, without the issuer's certificate.

    An ECDSA signature is two numbers below the curve order. With a 256-bit curve
    both always fit in 256 bits. With P-384 the chance of that is about 2**-256.
    """
    name = display(cert.issuer)
    if not cert.signature_algorithm_oid.dotted_string.startswith("1.2.840.10045.4."):
        return CaKey(name, "not ECDSA", False, True)
    try:
        bits = max(number.bit_length() for number in decode_dss_signature(cert.signature))
    except ValueError:
        return CaKey(name, "unreadable ECDSA signature", False, True)
    if bits <= 256:
        return CaKey(name, "ECDSA P-256", True, True)
    return CaKey(name, "ECDSA above 256 bits", False, True)


def issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    if cert.issuer != issuer.subject:
        return False
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        return False


def build_paths(
    cert: x509.Certificate, pool: list[x509.Certificate], private: list[x509.Certificate]
) -> list[ChainPath]:
    """Return every path from cert towards a root, using only the certificates in pool."""
    paths: list[ChainPath] = []

    def walk(current: x509.Certificate, seen: list[x509.Certificate], cas: list[CaKey]) -> None:
        if current in private:
            paths.append(ChainPath(cas, True, True))
            return
        if is_ca(current) and issued_by(current, current):
            paths.append(ChainPath(cas, True, False))
            return
        if root := next((r for r in private if issued_by(current, r)), None):
            paths.append(ChainPath([*cas, own_key(root)], True, True))
            return
        issuers = [c for c in pool if c not in seen and is_ca(c) and issued_by(current, c)]
        if not issuers or len(seen) >= MAX_PATH:
            # Servers leave out the root, so a CA certificate at the top is the normal case.
            paths.append(ChainPath([*cas, signer_key(current)], is_ca(current), False))
            return
        for issuer in issuers:
            walk(issuer, [*seen, issuer], [*cas, own_key(issuer)])

    walk(cert, [cert], [own_key(cert)] if is_ca(cert) else [])
    return paths


# --- checks ---------------------------------------------------------------


def has_client_auth(cert: x509.Certificate) -> bool:
    try:
        usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False
    return ExtendedKeyUsageOID.CLIENT_AUTH in usage


def check_leaf(
    cert: x509.Certificate,
    source: Source,
    private: list[x509.Certificate],
    now: datetime,
    deadline: datetime,
    report: Report,
) -> bool:
    """Check one server certificate. Return False if part of its chain was not seen."""
    name, expires = leaf_name(cert), cert.not_valid_after_utc
    where = f"{source.name}: {name}"
    if expires < now:
        report.warnings.append(f"{where}: expired on {expires:%Y-%m-%d}, not checked")
        return True
    if cert.issuer == cert.subject:
        report.warnings.append(f"{where}: self-signed, not checked")
        return True
    paths = build_paths(cert, source.certs, private)
    public = [p for p in paths if not p.private]
    if not public:
        report.warnings.append(f"{where}: chains to a private root, not checked")
        return True

    def add(rule: str, severity: str, message: str, path: ChainPath | None = None) -> None:
        shown = [str(ca) for ca in path.cas] if path else []
        report.findings.append(Finding(rule, severity, source.name, name, f"{expires:%Y-%m-%d}", message, shown))

    weak = [p for p in public if p.weak]
    if weak:
        culprits = ", ".join(dict.fromkeys(ca.name for p in weak for ca in p.weak))
        if len(weak) < len(paths):
            add("p256-ca-some-paths", "medium",
                f"one possible path uses a P-256 CA ({culprits}), another does not; the client decides", weak[0])
        elif expires >= deadline:
            add("p256-ca", "critical",
                f"P-256 CA: {culprits}. Chrome stops accepting this on {deadline:%Y-%m-%d}, before it expires", weak[0])
        else:
            add("p256-ca-renewal", "high",
                f"P-256 CA: {culprits}. This one expires in time, but a renewal from the same CA "
                f"that runs past {deadline:%Y-%m-%d} will stop working in Chrome", weak[0])
    if has_client_auth(cert):
        add("client-auth", "medium",
            "allows client authentication. Public certificates issued from 2027-03-15 cannot, so mutual TLS "
            "that relies on it fails after renewal")
    lifetime = expires - cert.not_valid_before_utc + timedelta(seconds=1)
    if lifetime > timedelta(days=NEW_MAX_DAYS) and expires >= DEADLINE:
        add("long-lifetime", "low",
            f"valid for {lifetime.days} days. Its replacement can last {NEW_MAX_DAYS} days at most")
    return bool(weak) or all(p.complete for p in public)


def check_cas(source: Source, now: datetime, report: Report) -> None:
    """Check a file that holds only CA certificates, such as chain.pem."""
    for cert in source.certs:
        if cert.not_valid_after_utc < now:
            continue
        key, signer = own_key(cert), signer_key(cert)
        if key.weak or signer.weak:
            who = "has a P-256 key" if key.weak else f"is signed by a P-256 CA ({signer.name})"
            report.findings.append(
                Finding("p256-ca-file", "high", source.name, key.name, f"{cert.not_valid_after_utc:%Y-%m-%d}",
                        f"this CA certificate {who}; server certificates below it are affected"))


def audit(
    sources: list[Source], private: list[x509.Certificate], now: datetime, deadline: datetime, report: Report
) -> Report:
    incomplete: list[tuple[x509.Certificate, str]] = []
    complete: set[x509.Certificate] = set()
    for source in sources:
        report.checked += len(source.certs)
        leaves = [c for c in source.certs if not is_ca(c)]
        if not leaves:
            check_cas(Source(source.name, [c for c in source.certs if c not in private]), now, report)
        for leaf in leaves:
            if check_leaf(leaf, source, private, now, deadline, report):
                complete.add(leaf)
            else:
                incomplete.append((leaf, source.name))
    for leaf, name in incomplete:
        if leaf not in complete:
            report.warnings.append(f"{name}: {leaf_name(leaf)}: intermediate missing, only the issuing CA's key was judged")
    report.findings.sort(key=lambda f: -SEVERITIES.index(f.severity))
    return report


# --- command line ---------------------------------------------------------


def parse_date(text: str) -> datetime:
    try:
        return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected YYYY-MM-DD") from exc


def print_text(report: Report) -> None:
    for f in report.findings:
        print(f"{f.severity.upper():<8} {f.rule:<18} {f.subject}  (expires {f.expires})  {f.source}")
        print(f"         {f.message}")
        if f.path:
            print(f"         path: {' <- '.join(['leaf', *f.path])}")
    print(f"{report.checked} certificate(s) read, {len(report.findings)} finding(s)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("paths", nargs="+", metavar="PATH", help="file, directory, or - for stdin")
    parser.add_argument("--private-root", action="append", default=[], metavar="FILE",
                        help="root(s) of your own CA; chains to them are not checked (repeatable)")
    parser.add_argument("--deadline", type=parse_date, default=DEADLINE, metavar="DATE",
                        help="day Chrome starts to reject P-256 CAs (default 2027-03-15)")
    parser.add_argument("--now", type=parse_date, default=None, metavar="DATE", help="check as if today were DATE")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="medium", help="lowest severity for exit code 1")
    parser.add_argument("--strict", action="store_true", help="exit code 2 when there are warnings but no failure")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    report = Report()
    try:
        private = [cert for source in read_inputs(args.private_root, report) for cert in source.certs]
        sources = read_inputs(args.paths, report)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    audit(sources, private, args.now or datetime.now(timezone.utc), args.deadline, report)
    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        print_text(report)
    for warning in report.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    limit = SEVERITIES.index(args.fail_on)
    if any(SEVERITIES.index(f.severity) >= limit for f in report.findings):
        return 1
    return 2 if args.strict and report.warnings else 0


if __name__ == "__main__":
    sys.exit(main())
