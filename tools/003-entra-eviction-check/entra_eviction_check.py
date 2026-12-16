#!/usr/bin/env python3
"""Find suspicious Entra ID device registrations and check that they were really evicted.

Reads exported sign-in and audit logs (JSON or JSON Lines). Makes no network calls.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

SEVERITIES = ["info", "medium", "high", "critical"]

# Audit activity names, compared in lower case.
REGISTER = {"register device", "add device"}
OWNER = {"add registered owner to device", "add registered users to device"}
REMOVE = {"delete device", "hard delete device", "unregister device"}
RESTORE = {"restore device"}
KEY_ADD = {"add windows hello for business credential"}
KEY_DELETE = {"delete windows hello for business credential"}
REVOKE = {"update stsrefreshtokenvalidfrom timestamp"}
PASSWORD = {
    "reset password", "change user password", "reset password (by admin)",
    "reset password (self-service)", "change password (self-service)",
}

TOOL_NAME = re.compile(r"^(MH-[0-9A-F]{16}|GraphSpy.*)$")
SCRIPT_AGENT = re.compile(
    r"^(python-requests|python-httpx|aiohttp|undici|node-fetch|axios|guzzlehttp|node)(/|$)", re.I)
# Defaults of ROADtools and GraphSpy. Real Windows 11 devices normally report a fourth number.
TOOL_BUILD = re.compile(r"\b10\.0\.(19041\.928|26100)(?![\d.])")
MERGE_GAP = timedelta(minutes=2)


class InputError(Exception):
    """The input cannot support a trustworthy answer."""


@dataclass
class Event:
    time: datetime
    action: str
    users: set[str] = field(default_factory=set)
    ids: set[str] = field(default_factory=set)
    name: str = ""
    correlation: str = ""
    agents: list[str] = field(default_factory=list)
    builds: list[str] = field(default_factory=list)


@dataclass
class SignIn:
    time: datetime
    users: set[str]
    device_code: bool
    app: str
    ip: str
    device_id: str
    device_name: str


@dataclass
class Registration:
    time: datetime
    name: str
    users: set[str] = field(default_factory=set)
    ids: set[str] = field(default_factory=set)
    core_ids: set[str] = field(default_factory=set)
    correlations: set[str] = field(default_factory=set)
    actions: set[str] = field(default_factory=set)
    agents: list[str] = field(default_factory=list)
    builds: list[str] = field(default_factory=list)


@dataclass
class Logs:
    events: list[Event] = field(default_factory=list)
    signins: list[SignIn] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def parse_time(value: Any) -> datetime | None:
    """Parse an ISO 8601 time. Entra uses up to seven fractional digits; none means UTC."""
    match = re.fullmatch(
        r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?", str(value).strip())
    if not match:
        return None
    day, clock, fraction, zone = match.groups()
    zone = "+00:00" if zone in (None, "Z") else zone
    try:
        parsed = datetime.fromisoformat(f"{day}T{clock}.{(fraction or '0')[:6]:0<6}{zone}")
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc)


def camel(value: Any) -> Any:
    """Lower the first letter of every key, so PowerShell objects match the Graph names."""
    if isinstance(value, dict):
        return {str(k)[:1].lower() + str(k)[1:]: camel(v) for k, v in value.items()}
    return [camel(v) for v in value] if isinstance(value, list) else value


def as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def dicts(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def identity(*values: Any) -> set[str]:
    return {text(v).lower() for v in values if text(v)}


def read_records(path: str) -> tuple[list[dict[str, Any]], bool]:
    """Return the records of one export and whether the export says more pages follow."""
    raw = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
    encoding = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        content = raw.decode(encoding)
    except UnicodeDecodeError as exc:
        raise InputError(f"{path}: not a text file ({exc.reason})") from exc
    try:
        documents = [json.loads(content)]
    except json.JSONDecodeError:
        documents = []
        for number, line in enumerate(content.splitlines(), 1):
            if not line.strip():
                continue
            try:
                documents.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise InputError(f"{path}:{number}: not valid JSON or JSON Lines") from exc
    records: list[dict[str, Any]] = []
    more = False
    for document in documents:
        if isinstance(document, dict):
            more = more or bool(document.get("@odata.nextLink"))
            inner = next((document[k] for k in ("value", "records")
                          if isinstance(document.get(k), list)), None)
            document = [document] if inner is None else inner
        records += dicts(document)
    flat = []
    for record in map(camel, records):
        # Azure Monitor wraps the Graph fields in "properties".
        flat.append({**record, **as_dict(record.get("properties"))})
    return flat, more


def to_event(record: dict[str, Any], when: datetime) -> Event:
    action = text(record.get("activityDisplayName") or record.get("operationName")).lower()
    user = as_dict(as_dict(record.get("initiatedBy")).get("user"))
    targets = dicts(record.get("targetResources"))
    devices = [t for t in targets if text(t.get("type")).lower() == "device"]
    people = [t for t in targets if text(t.get("type")).lower() == "user"]
    if action in REGISTER | REMOVE | RESTORE and not devices:
        devices = [t for t in targets if t not in people][:1]
    event = Event(when, action, correlation=text(record.get("correlationId")))
    for person in people:
        event.users |= identity(person.get("userPrincipalName"), person.get("id"))
    # The actor owns a new device or key, but not a device that an admin deletes
    # or an account that an admin resets.
    if action in REGISTER or (action in KEY_ADD | KEY_DELETE | PASSWORD and not event.users):
        event.users |= identity(user.get("userPrincipalName"), user.get("id"))
    for device in devices:
        event.ids |= identity(device.get("id"))
        event.name = event.name or text(device.get("displayName"))
    details = dicts(record.get("additionalDetails"))
    for detail in details:
        key = text(detail.get("key")).lower().replace(" ", "").replace("-", "")
        if key == "useragent":
            event.agents.append(text(detail.get("value")))
        elif key == "deviceid":
            event.ids |= identity(detail.get("value"))
        elif "osversion" in key:
            event.builds.append(text(detail.get("value")))
    if text(record.get("userAgent")):
        event.agents.append(text(record["userAgent"]))
    for target in targets:
        for prop in dicts(target.get("modifiedProperties")):
            if "osversion" in text(prop.get("displayName")).lower():
                event.builds.append(text(prop.get("newValue")))
    return event


def load(paths: Iterable[str]) -> Logs:
    """Read and normalise every export, with a warning for each blind spot found."""
    logs = Logs()
    audits = signins = bad_times = unknown = 0
    has_protocol = False
    seen: set[str] = set()
    for path in paths:
        records, more = read_records(path)
        if more:
            logs.warnings.append(f"{path}: export is cut off (@odata.nextLink); fetch every page")
        for record in records:
            is_audit = "targetResources" in record or "activityDisplayName" in record
            is_signin = not is_audit and (
                "appDisplayName" in record or "conditionalAccessStatus" in record)
            if not (is_audit or is_signin):
                unknown += 1
                continue
            when = parse_time(record.get("activityDateTime") or record.get("createdDateTime")
                              or record.get("time"))
            if when is None:
                bad_times += 1
                continue
            key = text(record.get("id"))
            if key and key in seen:
                continue  # the same record exported twice
            seen.add(key)
            if is_audit:
                audits += 1
                if text(record.get("result") or "success").lower() == "success":
                    logs.events.append(to_event(record, when))
                continue
            signins += 1
            protocol = text(record.get("authenticationProtocol"))
            transfer = text(record.get("originalTransferMethod"))
            has_protocol = has_protocol or bool(protocol or transfer)
            code = as_dict(record.get("status")).get("errorCode", record.get("resultType", 0))
            if text(code) not in ("0", ""):
                continue
            device = as_dict(record.get("deviceDetail"))
            logs.signins.append(SignIn(
                when, identity(record.get("userPrincipalName"), record.get("userId")),
                protocol.lower() == "devicecode" or transfer.lower() == "devicecodeflow",
                text(record.get("appDisplayName")),
                text(record.get("ipAddress") or record.get("callerIpAddress")),
                text(device.get("deviceId")).lower(), text(device.get("displayName"))))
    if not audits:
        raise InputError("no audit log records found, so device registrations cannot be checked")
    if not signins:
        logs.warnings.append("no sign-in records: device code sign-ins cannot be linked")
    elif not has_protocol:
        logs.warnings.append("sign-ins have no authenticationProtocol (Graph v1.0 omits it): "
                             "device code sign-ins cannot be linked; export from the beta endpoint")
    if bad_times:
        logs.warnings.append(f"{bad_times} record(s) skipped: unreadable time")
    if unknown:
        logs.warnings.append(f"{unknown} record(s) skipped: not a sign-in or audit record")
    logs.events.sort(key=lambda e: e.time)
    logs.signins.sort(key=lambda s: s.time)
    return logs


def group_registrations(events: list[Event]) -> list[Registration]:
    """Merge the audit records that one device registration produces."""
    groups: list[Registration] = []
    for event in events:
        if event.action not in REGISTER:
            continue
        near = [g for g in groups if g.name == event.name and (
            not event.users or not g.users or event.users & g.users)]
        # A shared ID is certain. Otherwise accept the same name shortly before, but only
        # for the other half of the pair, so that two victims are never merged.
        group = next((g for g in near if event.correlation in g.correlations
                      or event.ids & g.ids), None) or next(
            (g for g in near if event.time - g.time <= MERGE_GAP
             and event.action not in g.actions), None)
        if group is None:
            group = Registration(event.time, event.name)
            groups.append(group)
        group.actions.add(event.action)
        group.users |= event.users
        group.ids |= event.ids
        group.correlations |= {event.correlation} - {""}
        group.agents += event.agents
        group.builds += event.builds
        if event.action == "add device":
            group.core_ids |= event.ids
    for event in events:
        if event.action in OWNER and event.correlation:
            for group in groups:
                if event.correlation in group.correlations:
                    group.users |= event.users
    return groups


def concerns(event: Event, device: Registration, name_is_unique: bool) -> bool:
    """Whether a delete or restore record is about this registration.

    Attack tools reuse one name for several victims, so a name alone is only
    accepted when a single registration in the logs has it.
    """
    if event.ids & device.ids:
        return True
    if event.action != "unregister device" and event.ids and device.core_ids:
        return False
    return name_is_unique and bool(event.name) and event.name == device.name


def stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def assess(device: Registration, devices: list[Registration], logs: Logs,
           window: timedelta, extra_name: re.Pattern[str] | None) -> dict[str, Any] | None:
    """Return a finding for a suspicious registration, or None."""
    strong: list[str] = []
    weak: list[str] = []
    linked = [s for s in logs.signins if s.device_code and s.users & device.users
              and timedelta(0) <= device.time - s.time <= window]
    if linked:
        last = linked[-1]
        seconds = int((device.time - last.time).total_seconds())
        strong.append(f"registered {seconds}s after a device code sign-in"
                      f" ({last.app or 'unknown app'}, {last.ip or 'unknown IP'})")
    if TOOL_NAME.match(device.name):
        strong.append("default device name of an attack tool")
    if extra_name and extra_name.search(device.name):
        strong.append("name matches --name-pattern")
    script = next((a for a in device.agents if SCRIPT_AGENT.match(a)), "")
    if script:
        strong.append(f"registered by a script ({script})")
    if any(TOOL_BUILD.search(b) for b in device.builds + device.agents):
        weak.append("default OS build of an attack tool")
    namesakes = [d for d in devices if d is not device and d.name == device.name]
    if device.name and any(d.users and device.users and not d.users & device.users
                           for d in namesakes):
        weak.append("same device name registered by another user")
    if not strong and not weak:
        return None

    after = [e for e in logs.events if e.time >= device.time]
    about = [e for e in after if e.action in REMOVE | RESTORE
             and concerns(e, device, not namesakes)]
    removed = about[-1].time if about and about[-1].action in REMOVE else None
    mine = [e for e in after if e.users & device.users]
    revokes = [e.time for e in mine if e.action in REVOKE]
    contained = sorted(revokes + [e.time for e in mine if e.action in PASSWORD])
    added = [e for e in mine if e.action in KEY_ADD and e.time - device.time <= window]
    deleted = [e for e in mine if e.action in KEY_DELETE]
    keys_left = max(0, len(added) - len(deleted))
    reused = [s for s in logs.signins if contained and s.time > contained[0]
              and (s.device_id in device.ids
                   or bool(device.name) and s.device_name == device.name
                   and bool(s.users & device.users))]

    todo: list[str] = []
    if removed is None:
        todo.append("delete the device object")
    if keys_left:
        todo.append(f"delete {keys_left} Windows Hello for Business key(s)")
    if removed is None or not any(t >= removed for t in revokes):
        todo.append("then revoke the user's sessions")
    if removed is None:
        status = "false-eviction" if contained else "open"
    else:
        status = "incomplete" if todo else "evicted"
    if status == "evicted":
        severity = "info"
    elif not strong:
        severity = "medium"
    else:
        severity = "critical" if status == "false-eviction" else "high"

    evidence = []
    if contained and removed is None:
        evidence.append(f"sessions or password reset at {stamp(contained[0])},"
                        " but no device deletion in the logs")
    if reused:
        evidence.append(f"device signed in {len(reused)} time(s) after that reset,"
                        f" last at {stamp(reused[-1].time)}")
    if not device.users:
        evidence.append("the logs do not name the user, so sign-ins and resets cannot be linked")
    if removed is None and namesakes and any(
            e.action in REMOVE and e.name == device.name and not e.ids for e in after):
        evidence.append("a device with this name was deleted, but the logs do not say which one")
    return {
        "severity": severity, "status": status, "device": device.name,
        "users": sorted(u for u in device.users if "@" in u) or sorted(device.users),
        "registered": stamp(device.time), "signals": strong + weak,
        "evidence": evidence, "todo": todo,
        "ids": sorted(device.ids),
    }


def analyse(logs: Logs, window: timedelta = timedelta(minutes=30),
            extra_name: re.Pattern[str] | None = None) -> list[dict[str, Any]]:
    devices = group_registrations(logs.events)
    found = [f for d in devices if (f := assess(d, devices, logs, window, extra_name))]
    return sorted(found, key=lambda f: (-SEVERITIES.index(f["severity"]), f["registered"]))


def safe(value: str) -> str:
    """Device names are chosen by the attacker, so never print control characters."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in value)


def render(findings: list[dict[str, Any]]) -> str:
    lines = []
    for item in findings:
        lines.append(f"{item['severity'].upper():<8} {item['status']:<14} "
                     f"{item['device'] or '(no name)'}  {', '.join(item['users']) or '(no user)'}"
                     f"  registered {item['registered']}")
        lines += [f"         why:  {s}" for s in item["signals"]]
        lines += [f"         note: {s}" for s in item["evidence"]]
        if item["todo"]:
            lines.append(f"         todo: {'; '.join(item['todo'])}")
    return "\n".join(map(safe, lines))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Find suspicious Entra ID device registrations in exported logs and check "
                    "whether each one was really evicted.",
        epilog="Exit codes: 0 nothing at or above --fail-on, 1 findings, 2 error.")
    parser.add_argument("files", nargs="+", help="sign-in and audit log exports, or - for stdin")
    parser.add_argument("--window", type=int, default=30, metavar="MIN",
                        help="minutes between sign-in, registration and key (default: 30)")
    parser.add_argument("--name-pattern", metavar="REGEX",
                        help="also treat device names that match this as suspicious")
    parser.add_argument("--fail-on", choices=SEVERITIES[1:], default="medium",
                        help="lowest severity that fails the run (default: medium)")
    parser.add_argument("--strict", action="store_true",
                        help="exit 2 when the export has blind spots")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    try:
        if args.window < 1:
            raise InputError("--window must be at least 1")
        extra = re.compile(args.name_pattern) if args.name_pattern else None
        logs = load(args.files)
        findings = analyse(logs, timedelta(minutes=args.window), extra)
    except (InputError, OSError, re.error, OverflowError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for warning in logs.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    failing = [f for f in findings
               if SEVERITIES.index(f["severity"]) >= SEVERITIES.index(args.fail_on)]
    if args.json:
        print(json.dumps({"findings": findings, "warnings": logs.warnings}, indent=2))
    else:
        if findings:
            print(render(findings))
        print(f"{len(group_registrations(logs.events))} registration(s), "
              f"{len(findings)} suspicious, {len(failing)} need action")
    if args.strict and logs.warnings:
        return 2
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
