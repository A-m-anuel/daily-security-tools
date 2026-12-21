#!/usr/bin/env python3
"""Find OpenVEX statements that hide more, or less, than their author meant.

A "fixed" or "not_affected" statement makes a scanner drop a finding. Which
findings are dropped depends on how the statement's package URL (purl) matches
the purls in an SBOM. This tool applies the same published matching rules
offline and reports statements whose reach is wrong.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
SUPPRESSING = ("not_affected", "fixed")
# Ecosystems whose findings some scanners report under a GHSA ID, others under a CVE.
LANGUAGE_TYPES = {"cargo", "composer", "gem", "golang", "hex", "maven", "npm", "nuget", "pub",
                  "pypi", "swift"}
MAX_LISTED = 5


class InputError(Exception):
    """The input cannot be read completely, so no verdict is possible."""


@dataclass(frozen=True)
class Purl:
    raw: str
    type: str
    path: str  # namespace and name
    version: str
    qualifiers: frozenset[tuple[str, str]]

    @property
    def package(self) -> tuple[str, str]:
        return self.type, self.path


@dataclass
class Target:
    """A product or subcomponent. Any one of its purls is enough for a match."""
    label: str
    purls: list[Purl]
    bad: list[str]

    def matches(self, component: Purl) -> bool:
        return any(purl_matches(purl, component) for purl in self.purls)


@dataclass
class Statement:
    source: str
    number: int
    status: str
    vuln: str
    ids: set[str]
    products: list[tuple[Target, list[Target]]]


@dataclass
class Sbom:
    source: str
    purls: list[Purl]
    skipped: int  # components without a usable purl


@dataclass
class Finding:
    severity: str
    rule: str
    source: str
    statement: int
    vulnerability: str
    target: str
    message: str
    components: list[str] = field(default_factory=list)


def parse_purl(raw: str) -> Purl:
    """Split a purl. Raises ValueError if it is not one."""
    body, _, _subpath = raw.strip().partition("#")
    body, _, query = body.partition("?")
    scheme, _, rest = body.partition(":")
    kind, _, path = rest.strip("/").partition("/")
    if scheme.lower() != "pkg" or not kind or not path:
        raise ValueError(f"not a package URL: {raw!r}")
    # Only an "@" in the last segment starts a version: npm scopes also use "@".
    head, slash, name = path.rpartition("/")
    name, _, version = name.partition("@")
    if not name:
        raise ValueError(f"package URL has no name: {raw!r}")
    kind = kind.lower()
    full = unquote(head + slash + name)
    if kind == "pypi":
        full = full.lower().replace("_", "-")
    elif kind in ("deb", "github", "bitbucket"):
        full = full.lower()
    pairs = (part.partition("=") for part in query.split("&") if part)
    qualifiers = frozenset((key.lower(), unquote(value)) for key, _, value in pairs if value)
    return Purl(raw.strip(), kind, full, unquote(version), qualifiers)


def purl_matches(wanted: Purl, component: Purl) -> bool:
    """Does a purl in a VEX statement cover this component?

    No version covers every version. A version must be equal, character for
    character. Every qualifier in the statement must be on the component, while
    extra qualifiers on the component are ignored.
    """
    return (wanted.package == component.package
            and wanted.version in ("", component.version)
            and wanted.qualifiers <= component.qualifiers)


def load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as exc:
        raise InputError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise InputError(f"{path}: expected a JSON object")
    return data


def as_list(value: Any, where: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise InputError(f"{where}: expected a list")
    return value


def read_target(item: Any, where: str) -> Target:
    if isinstance(item, str):  # OpenVEX before 0.2.0
        item = {"@id": item}
    if not isinstance(item, dict):
        raise InputError(f"{where}: expected an object or a string")
    identifiers = item.get("identifiers") or {}
    if not isinstance(identifiers, dict):
        raise InputError(f"{where}: 'identifiers' must be an object")
    names = [v for v in (item.get("@id"), identifiers.get("purl")) if isinstance(v, str) and v]
    target = Target(names[0] if names else "(no identifier)", [], [])
    for name in dict.fromkeys(names):
        try:
            target.purls.append(parse_purl(name))
        except ValueError:
            target.bad.append(name)
    return target


def load_vex(path: Path) -> list[Statement]:
    data = load_json(path)
    if "openvex" not in str(data.get("@context", "")) or "statements" not in data:
        raise InputError(f"{path}: not an OpenVEX document")
    result = []
    for number, item in enumerate(as_list(data["statements"], str(path)), 1):
        where = f"{path}: statement {number}"
        if not isinstance(item, dict):
            raise InputError(f"{where}: expected an object")
        status = item.get("status")
        if status not in STATUSES:
            raise InputError(f"{where}: unknown status {status!r}")
        vuln = item.get("vulnerability")
        if isinstance(vuln, str):  # OpenVEX before 0.2.0
            vuln = {"name": vuln}
        name = vuln.get("name") if isinstance(vuln, dict) else None
        if not isinstance(name, str) or not name:
            raise InputError(f"{where}: no vulnerability name")
        aliases = as_list(vuln.get("aliases"), where)
        shared = as_list(item.get("subcomponents"), where)  # OpenVEX before 0.2.0
        products = []
        for product in as_list(item.get("products"), where):
            own = as_list(product.get("subcomponents"), where) if isinstance(product, dict) else []
            products.append((read_target(product, where),
                             [read_target(sub, where) for sub in own or shared]))
        ids = {str(value).upper() for value in (name, *aliases)}
        result.append(Statement(str(path), number, status, name, ids, products))
    return result


def walk_components(items: Any, where: str) -> Iterator[dict[str, Any]]:
    stack = list(as_list(items, where))
    while stack:
        item = stack.pop()
        if not isinstance(item, dict):
            raise InputError(f"{where}: component is not an object")
        yield item
        stack.extend(as_list(item.get("components"), where))


def load_sbom(path: Path) -> Sbom:
    data = load_json(path)
    if data.get("bomFormat") != "CycloneDX":
        raise InputError(f"{path}: not a CycloneDX JSON SBOM")
    metadata = data.get("metadata") or {}
    root = metadata.get("component") if isinstance(metadata, dict) else None
    items = as_list(data.get("components"), str(path)) + ([root] if root else [])
    purls: dict[str, Purl] = {}
    skipped = 0
    for item in walk_components(items, str(path)):
        try:
            purl = parse_purl(str(item.get("purl") or ""))
            purls[purl.raw] = purl
        except ValueError:
            skipped += 1
    if not purls:
        raise InputError(f"{path}: no component has a package URL, nothing can be matched")
    return Sbom(str(path), sorted(purls.values(), key=lambda p: p.raw), skipped)


def explain_miss(target: Target, components: list[Purl]) -> tuple[str, list[str]] | None:
    """Why does the target match nothing although its package is present?"""
    for wanted in target.purls:
        same = [c for c in components if c.package == wanted.package]
        if not same:
            continue
        version = [c for c in same if wanted.version in ("", c.version)]
        if not version:
            found = ", ".join(sorted({c.version or "(none)" for c in same})[:MAX_LISTED])
            return (f"version {wanted.version} is not in the SBOM, which has {found}",
                    [c.raw for c in same])
        missing = set.intersection(*({k for k, _ in wanted.qualifiers - c.qualifiers}
                                     for c in version))
        names = ", ".join(sorted(missing or {k for k, _ in wanted.qualifiers}))
        return f"qualifier not on the component or different: {names}", [c.raw for c in version]
    return None


def check_statement(st: Statement, sboms: list[Sbom],
                    keep: list[tuple[str, Purl]]) -> list[Finding]:
    """Check one statement. Only suppressing statements can hide a finding."""
    findings: list[Finding] = []

    def add(severity: str, rule: str, target: str, message: str,
            components: list[str] | None = None) -> None:
        findings.append(Finding(severity, rule, st.source, st.number, st.vuln, target, message,
                                sorted(set(components or []))))

    if st.status not in SUPPRESSING:
        return findings
    if not st.products:
        add("medium", "no-product", "(none)", "names no product, so its reach is undefined")

    kinds: set[str] = set()
    for product, subs in st.products:
        for target in (product, *subs):
            if not target.purls:
                add("medium", "no-purl", target.label,
                    "has no valid package URL, so purl-based scanners cannot match it")
        if not product.purls or any(not sub.purls for sub in subs):
            continue
        # The vulnerable package is the subcomponent if there is one.
        scope = [s for s in sboms if any(product.matches(c) for c in s.purls)] if subs else sboms
        in_scope = [c for s in scope for c in s.purls]
        every = [c for s in sboms for c in s.purls]
        if subs and any(not p.version for p in product.purls):
            add("low", "all-releases", product.label,
                "product has no version, so the statement also covers every future release")
        for target in subs or [product]:
            inside = f" inside {product.label}" if subs else ""
            kinds |= {p.type for p in target.purls}
            hit = [c.raw for c in in_scope if target.matches(c)]
            if any(not p.version for p in target.purls):
                why = ("versions from before the fix are hidden too" if st.status == "fixed"
                       else "every version is hidden, whether it was assessed or not")
                add("high", "no-version", target.label, f"no version{inside}: {why}", hit)
            for vuln, purl in keep:
                if vuln in st.ids and target.matches(purl) and (scope or not sboms):
                    add("critical", "hides-known", target.label,
                        f"hides {vuln} in {purl.raw}, which you marked as really affected{inside}")
            if not sboms or hit:
                continue
            blocker = target if scope else product
            miss = explain_miss(blocker, in_scope if scope else every)
            if miss:
                add("medium", "no-effect", blocker.label, miss[0], miss[1])
            else:
                add("low", "not-in-sbom", blocker.label, "package is in none of the SBOMs")

    if kinds & LANGUAGE_TYPES:
        for prefix in ("CVE-", "GHSA-"):
            if not any(name.startswith(prefix) for name in st.ids):
                add("low", "one-id", st.vuln,
                    f"no {prefix[:-1]} ID in name or aliases: a scanner that reports the finding "
                    "under that ID will not apply the statement")
    return findings


def parse_keep(text: str) -> tuple[str, Purl]:
    vuln, _, raw = text.partition("=")
    try:
        purl = parse_purl(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if not vuln or not purl.version:
        raise argparse.ArgumentTypeError("expected ID=PURL, with a version in the purl")
    return vuln.upper(), purl


def print_text(findings: list[Finding], statements: int, sboms: int) -> None:
    for f in findings:
        print(f"{f.severity.upper():<8} {f.rule:<11} {f.vulnerability}  "
              f"[{f.source}, statement {f.statement}]")
        print(f"         {f.target}")
        print(f"         {f.message}")
        for name in f.components[:MAX_LISTED]:
            print(f"         - {name}")
        if len(f.components) > MAX_LISTED:
            print(f"         - and {len(f.components) - MAX_LISTED} more")
    print(f"{statements} statement(s), {sboms} SBOM(s), {len(findings)} finding(s)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Find OpenVEX statements that hide too much, or that have no effect.",
        epilog="Exit codes: 0 no finding at or above --fail-on, 1 findings, 2 error.")
    parser.add_argument("vex", nargs="+", type=Path, help="OpenVEX JSON document")
    parser.add_argument("--sbom", action="append", default=[], type=Path,
                        help="CycloneDX JSON SBOM the statements are used with (repeatable)")
    parser.add_argument("--keep", action="append", default=[], type=parse_keep, metavar="ID=PURL",
                        help="a finding that must never be hidden, such as "
                             "CVE-2020-14343=pkg:pypi/pyyaml@5.3.1 (repeatable)")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                        help="lowest severity that gives exit code 1 (default: medium)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        statements = [st for path in args.vex for st in load_vex(path)]
        sboms = [load_sbom(path) for path in args.sbom]
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for sbom in sboms:
        if sbom.skipped:
            print(f"warning: {sbom.source}: {sbom.skipped} component(s) without a usable "
                  "package URL were not compared", file=sys.stderr)
    findings = [f for st in statements for f in check_statement(st, sboms, args.keep)]
    findings.sort(key=lambda f: -SEVERITIES.index(f.severity))
    if args.json:
        print(json.dumps({"statements": len(statements), "sboms": [s.source for s in sboms],
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print_text(findings, len(statements), len(sboms))
    limit = SEVERITIES.index(args.fail_on)
    return int(any(SEVERITIES.index(f.severity) >= limit for f in findings))


if __name__ == "__main__":
    sys.exit(main())
