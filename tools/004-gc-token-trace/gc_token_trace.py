#!/usr/bin/env python3
"""Trace theft and use of the Kubernetes garbage collector token (CVE-2026-126533).

Reads exported kube-apiserver audit logs and `kubectl get -o json` output.
Works offline and never contacts a cluster.
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from itertools import chain
from pathlib import Path
from typing import Any, TextIO, TypeGuard

GC_USER = "system:serviceaccount:kube-system:generic-garbage-collector"
KCM_USER = "system:kube-controller-manager"
CONTROLLER_USERS = (GC_USER, KCM_USER)
PROXY_RESOURCES = {"pods", "services", "nodes"}
WRITE_VERBS = {"create", "update", "patch", "delete", "deletecollection"}
READ_VERBS = {"get", "list", "watch"}
SEVERITIES = ("info", "medium", "high", "critical")
MAX_EXAMPLES = 5

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class InputError(Exception):
    """The input cannot be read or holds nothing this tool understands."""


@dataclass
class Request:
    """The parts of one audit event that the checks need."""

    time: datetime
    user: str
    verb: str
    resource: str
    subresource: str
    namespace: str
    name: str
    source: str
    refused: bool

    @property
    def target(self) -> str:
        kind = f"{self.resource}/{self.subresource}" if self.subresource else self.resource
        return " ".join(p for p in (kind, "/".join(filter(None, (self.namespace, self.name)))) if p)

    @property
    def is_proxy(self) -> bool:
        return self.subresource == "proxy" and self.resource in PROXY_RESOURCES

    @property
    def sensitive(self) -> bool:
        return self.verb in WRITE_VERBS or (self.resource == "secrets" and self.verb in READ_VERBS)


@dataclass
class Finding:
    kind: str
    severity: str
    title: str
    time: str | None = None
    details: list[str] = field(default_factory=list)


@dataclass
class Evidence:
    """Everything collected from the input files in one pass."""

    audit_events: int = 0
    objects: int = 0
    unreadable: int = 0
    write_bodies: int = 0
    first: datetime | None = None
    last: datetime | None = None
    controller: dict[str, Request] = field(default_factory=dict)
    writers: dict[tuple[str, str, str], dict[str, datetime]] = field(
        default_factory=lambda: defaultdict(dict)
    )
    owners: dict[str, Finding] = field(default_factory=dict)


# --- reading -----------------------------------------------------------------


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def open_text(path: str) -> TextIO:
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return Path(path).open(encoding="utf-8", errors="replace")


def parse_line(line: str) -> Any:
    """Parse one JSON line; tolerate a log shipper's prefix such as a timestamp."""
    try:
        return json.loads(line)
    except json.JSONDecodeError:
        start = line.find("{")
        return json.loads(line[start:]) if start > 0 else None


def is_json(content: str) -> bool:
    try:
        json.loads(content)
    except json.JSONDecodeError:
        return False
    return True


def read_documents(path: str, evidence: Evidence) -> Iterator[Any]:
    """Yield JSON documents from JSON Lines or from one JSON file."""
    try:
        with open_text(path) as handle:
            first = next((line for line in handle if line.strip()), "")
            lines: Iterable[str] = chain([first], handle)
            if first.lstrip()[:1] in ("{", "[") and not is_json(first):
                # Either one JSON document over many lines or a damaged first line.
                content = first + handle.read()
                if is_json(content):
                    yield json.loads(content)
                    return
                lines = content.splitlines()
            for line in lines:
                if not line.strip():
                    continue
                try:
                    document = parse_line(line)
                except json.JSONDecodeError:
                    document = None
                if document is None:
                    evidence.unreadable += 1
                else:
                    yield document
    except (OSError, EOFError) as error:
        raise InputError(f"{path}: {error}") from error


def unwrap(document: Any, depth: int = 0) -> Iterator[dict[str, Any]]:
    """Find audit events and Kubernetes objects inside lists and log envelopes."""
    if depth > 6:
        return
    if isinstance(document, list):
        for item in document:
            yield from unwrap(item, depth + 1)
        return
    if isinstance(document, str):
        if document.lstrip().startswith("{"):
            try:
                yield from unwrap(json.loads(document), depth + 1)
            except json.JSONDecodeError:
                return
        return
    if not isinstance(document, dict):
        return
    if "auditID" in document or (isinstance(document.get("metadata"), dict) and "kind" in document
                                 and not isinstance(document.get("items"), list)):
        yield document
        return
    # List/EventList, CloudWatch, and Azure Monitor style envelopes.
    for key in ("items", "events", "records", "message", "log", "properties"):
        if key in document:
            yield from unwrap(document[key], depth + 1)


# --- collecting --------------------------------------------------------------


def unsafe_owner_name(name: Any) -> TypeGuard[str]:
    """Names that the Kubernetes advisory says never refer to a real object."""
    return isinstance(name, str) and ("/" in name or "%" in name or name in (".", ".."))


def unsafe_owners(body: Any) -> list[str]:
    """Owner names in an object, a merge patch or a JSON patch that are unsafe."""
    found: list[str] = []

    def check(owners: Any) -> None:
        for owner in owners if isinstance(owners, list) else [owners]:
            name = owner.get("name") if isinstance(owner, dict) else None
            if unsafe_owner_name(name):
                found.append(name)

    if isinstance(body, dict):
        metadata = body.get("metadata")
        if isinstance(metadata, dict):
            check(metadata.get("ownerReferences") or [])
    elif isinstance(body, list):
        for operation in body:
            if not isinstance(operation, dict):
                continue
            path, value = str(operation.get("path", "")), operation.get("value")
            if path == "/metadata" and isinstance(value, dict):
                check(value.get("ownerReferences") or [])
            elif path.startswith("/metadata/ownerReferences"):
                check({"name": value} if path.endswith("/name") else value or [])
    return list(dict.fromkeys(found))


def proxy_target_name(name: str) -> str:
    """Proxy targets may be written as name:port or scheme:name:port."""
    parts = name.split(":")
    return parts[1] if len(parts) == 3 else parts[0]


def refused_by_apiserver(status: dict[str, Any]) -> bool:
    """True only if the API server itself rejected the request.

    The status code alone proves nothing: for a proxied request it is chosen by
    the backend, which the attacker controls. Reason and message come from the
    API server.
    """
    return (status.get("status") == "Failure" and bool(status.get("message"))
            and status.get("reason") in ("Forbidden", "Invalid"))


def text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def collect_event(event: dict[str, Any], evidence: Evidence) -> None:
    when = parse_time(event.get("requestReceivedTimestamp")) or parse_time(event.get("stageTimestamp"))
    if when is None:
        evidence.unreadable += 1
        return
    evidence.audit_events += 1
    evidence.first = min(evidence.first or when, when)
    evidence.last = max(evidence.last or when, when)

    ref = mapping(event.get("objectRef"))
    sources = event.get("sourceIPs")
    request = Request(
        time=when,
        user=text(mapping(event.get("user")).get("username")),
        verb=text(event.get("verb")),
        resource=text(ref.get("resource")),
        subresource=text(ref.get("subresource")),
        namespace=text(ref.get("namespace")),
        name=text(ref.get("name")),
        # All entries but the last can be set by the client.
        source=text(sources[-1]) if isinstance(sources, list) and sources else "",
        refused=refused_by_apiserver(mapping(event.get("responseStatus"))),
    )
    audit_id = text(event.get("auditID")) or f"#{evidence.audit_events}"
    if request.user in CONTROLLER_USERS:
        # One request is logged once per stage; a refusal is only known at the end.
        known = evidence.controller.get(audit_id)
        request.refused = request.refused or bool(known and known.refused)
        evidence.controller[audit_id] = request

    if request.verb not in WRITE_VERBS:
        return
    if request.resource in PROXY_RESOURCES and not request.subresource and request.verb != "delete":
        key = (request.resource, request.namespace, request.name)
        evidence.writers[key][request.user] = when
    bodies = [event[key] for key in ("requestObject", "responseObject") if event.get(key)]
    evidence.write_bodies += bool(bodies)
    names = list(dict.fromkeys(name for body in bodies for name in unsafe_owners(body)))
    if names:
        evidence.owners[f"event {audit_id}"] = Finding(
            "crafted-owner", "high", f"{request.user or 'unknown user'} wrote {request.target}", stamp(when),
            [f"owner reference name: {name}" for name in names] + [f"source address: {request.source or 'unknown'}"],
        )


def collect_object(item: dict[str, Any], evidence: Evidence) -> None:
    evidence.objects += 1
    names = unsafe_owners(item)
    if not names:
        return
    metadata = item["metadata"]
    where = "/".join(filter(None, (text(metadata.get("namespace")), text(metadata.get("name")))))
    managers = {text(mapping(m).get("manager")) for m in metadata.get("managedFields") or []} - {""}
    details = [f"owner reference name: {name}" for name in names]
    if managers:
        details.append(f"field managers: {', '.join(sorted(managers))}")
    evidence.owners[f"object {item.get('kind')} {where}"] = Finding(
        "crafted-owner", "high", f"{text(item.get('kind'))} {where} exists in the cluster",
        metadata.get("creationTimestamp"), details,
    )


def collect(paths: list[str]) -> Evidence:
    evidence = Evidence()
    for path in paths:
        for document in read_documents(path, evidence):
            for item in unwrap(document):
                if "auditID" in item:
                    collect_event(item, evidence)
                else:
                    collect_object(item, evidence)
    if not evidence.audit_events and not evidence.objects:
        raise InputError("no audit events or Kubernetes objects found in the input")
    return evidence


# --- analysing ---------------------------------------------------------------


def is_known(source: str, networks: list[Network], baseline: set[str]) -> bool:
    if not networks:
        return source in baseline
    try:
        address = ipaddress.ip_address(source)
    except ValueError:
        return False
    return any(address in network for network in networks)


def analyse(evidence: Evidence, networks: list[Network], window: timedelta) -> tuple[list[Finding], list[str]]:
    """Return findings (most severe first) and warnings about blind spots."""
    findings = list(evidence.owners.values())
    warnings: list[str] = []
    if evidence.unreadable:
        warnings.append(f"{evidence.unreadable} record(s) could not be read")
    if evidence.audit_events and not any(r.user == GC_USER for r in evidence.controller.values()):
        warnings.append("no garbage collector requests in the audit log, so theft would not be visible here; "
                        "check the audit policy and the export filter")

    for user in CONTROLLER_USERS:
        requests = sorted((r for r in evidence.controller.values() if r.user == user), key=lambda r: r.time)
        proxied = [r for r in requests if r.is_proxy]
        leaks = [r for r in proxied if not r.refused]
        others = [r for r in requests if not r.is_proxy]
        baseline = {r.source for r in others if leaks and r.time < leaks[0].time and r.source}
        judged = bool(networks or baseline)
        if leaks and not judged:
            warnings.append(f"no earlier requests by {user} to learn its normal address from; "
                            "pass --controller-ip to find use of the token")

        foreign = [r for r in others if judged and r.source and not is_known(r.source, networks, baseline)]
        foreign_ids = {id(r) for r in foreign}
        review = [r for r in others if r.sensitive and id(r) not in foreign_ids]
        findings += [proxy_finding(r, evidence, review, window) for r in proxied]
        by_source: dict[str, list[Request]] = defaultdict(list)
        for request in foreign:
            by_source[request.source].append(request)
        findings += [use_finding(user, source, used) for source, used in by_source.items()]

    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.time or ""))
    return findings, warnings


def proxy_finding(request: Request, evidence: Evidence, review: list[Request],
                  window: timedelta) -> Finding:
    key = (request.resource, request.namespace, proxy_target_name(request.name))
    writers = evidence.writers.get(key, {})
    details = [f"target written by {user} at {stamp(when)}" for user, when in writers.items()]
    if request.refused:
        return Finding("gc-proxy-request", "high", f"refused: {request.user} -> {request.target}",
                       stamp(request.time), [*details, "the API server rejected it, so no token was sent"])
    later = [r for r in review if request.time <= r.time <= request.time + window]
    details.append("the token may have been sent to this target")
    if later:
        minutes = int(window.total_seconds() // 60)
        details.append(f"{len(later)} write or Secret request(s) from its usual or an unjudged address "
                       f"in the next {minutes} min; review them")
    return Finding("gc-proxy-request", "critical", f"{request.user} -> {request.target}", stamp(request.time), details)


def use_finding(user: str, source: str, used: list[Request]) -> Finding:
    sensitive = [r for r in used if r.sensitive]
    counts = Counter(f"{r.verb} {r.resource or 'non-resource URL'}" for r in used)
    details = [f"{len(used)} request(s) until {stamp(used[-1].time)}: "
               + ", ".join(f"{what} x{n}" for what, n in counts.most_common(MAX_EXAMPLES))]
    details += [f"{stamp(r.time)} {r.verb} {r.target}" for r in sensitive[:MAX_EXAMPLES]]
    if len(sensitive) > MAX_EXAMPLES:
        details.append(f"and {len(sensitive) - MAX_EXAMPLES} more write or Secret request(s)")
    return Finding("token-use", "critical" if sensitive else "high",
                   f"{user} used from unexpected address {source}", stamp(used[0].time), details)


# --- output ------------------------------------------------------------------


def clean(value: str) -> str:
    """Names in the logs are attacker-controlled; keep control characters off the terminal."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in value)


def summary(evidence: Evidence) -> dict[str, Any]:
    return {
        "audit_events": evidence.audit_events,
        "first_event": stamp(evidence.first) if evidence.first else None,
        "last_event": stamp(evidence.last) if evidence.last else None,
        "gc_source_addresses": sorted({r.source for r in evidence.controller.values()
                                       if r.user == GC_USER and r.source}),
        "writes_with_body": evidence.write_bodies,
        "objects": evidence.objects,
    }


def print_text(findings: list[Finding], warnings: list[str], totals: dict[str, Any]) -> None:
    for finding in findings:
        print(clean(f"{finding.severity.upper():<8} {finding.kind:<16} {finding.time or '-'}  {finding.title}"))
        for detail in finding.details:
            print(clean(f"         {detail}"))
    for warning in warnings:
        print(clean(f"WARNING  {warning}"))
    if totals["audit_events"]:
        print(f"{totals['audit_events']} audit event(s), {totals['first_event']} to {totals['last_event']}")
        print(clean(f"garbage collector seen from: {', '.join(totals['gc_source_addresses']) or 'nowhere'}"))
        if not totals["writes_with_body"]:
            print("no request bodies in the log, so crafted owner references cannot be seen in it")
    if totals["objects"]:
        print(f"{totals['objects']} object(s) checked")
    print(f"{len(findings)} finding(s)")


def network(value: str) -> Network:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def positive(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = 0
    if not 0 < number <= 525600:
        raise argparse.ArgumentTypeError("must be between 1 and 525600 minutes")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gc_token_trace.py",
        description="Find theft and use of the Kubernetes garbage collector token (CVE-2026-126533) "
                    "in exported audit logs and `kubectl get -o json` output.",
        epilog="Exit codes: 0 nothing at or above --fail-on, 1 findings, 2 error.",
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help="JSON or JSON Lines, optionally .gz; - for stdin")
    parser.add_argument("--controller-ip", action="append", type=network, default=[], metavar="IP|CIDR",
                        help="address of a kube-controller-manager host (repeatable); default: learn it from the "
                             "requests before the first proxy request")
    parser.add_argument("--window", type=positive, default=60, metavar="MIN",
                        help="minutes after a proxy request to review (default: 60, the default token lifetime)")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="medium", help="lowest severity that fails the run")
    parser.add_argument("--strict", action="store_true", help="exit 2 when there are warnings but no findings")
    parser.add_argument("--json", action="store_true", help="print JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        evidence = collect(args.files)
    except InputError as error:
        print(f"error: {clean(str(error))}", file=sys.stderr)
        return 2
    findings, warnings = analyse(evidence, args.controller_ip, timedelta(minutes=args.window))
    totals = summary(evidence)
    if args.json:
        print(json.dumps({"summary": totals, "warnings": warnings, "findings": [asdict(f) for f in findings]},
                         indent=2))
    else:
        print_text(findings, warnings, totals)
    if any(SEVERITIES.index(f.severity) >= SEVERITIES.index(args.fail_on) for f in findings):
        return 1
    return 2 if args.strict and warnings else 0


if __name__ == "__main__":
    sys.exit(main())
