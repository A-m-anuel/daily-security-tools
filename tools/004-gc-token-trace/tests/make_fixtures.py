#!/usr/bin/env python3
"""Regenerate the synthetic fixtures. All names and addresses are made up."""

from __future__ import annotations

import json
from itertools import count
from pathlib import Path
from typing import Any

FIX = Path(__file__).parent / "fixtures"
GC = "system:serviceaccount:kube-system:generic-garbage-collector"
DEV = "dev@example.com"
CONTROLLER, CLUSTER_POD = "192.0.2.10", "198.51.100.77"
_ids = count(1)


def event(time: str, user: str, verb: str, resource: str, namespace: str = "", name: str = "",
          sub: str = "", ip: str | list[str] = CONTROLLER, **extra: Any) -> dict[str, Any]:
    ref = {"resource": resource, "namespace": namespace, "name": name, "subresource": sub, "apiVersion": "v1"}
    return {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata",
        "auditID": f"00000000-0000-4000-8000-{next(_ids):012d}", "stage": "ResponseComplete",
        "verb": verb, "user": {"username": user}, "sourceIPs": [ip] if isinstance(ip, str) else ip,
        "objectRef": {k: v for k, v in ref.items() if v}, "responseStatus": {"code": 200},
        "requestReceivedTimestamp": f"2026-12-10T{time}.000000Z", **extra,
    }


def owned(name: str, kind: str = "ConfigMap") -> dict[str, Any]:
    owner = {"apiVersion": "v1", "kind": "Pod", "name": name, "uid": "11111111-1111-4111-8111-111111111111"}
    return {"apiVersion": "v1", "kind": kind,
            "metadata": {"name": "notes", "namespace": "team-a", "ownerReferences": [owner]}}


def compromised() -> list[dict[str, Any]]:
    return [
        event("08:00:00", GC, "delete", "pods", "team-b", "job-1"),
        event("08:55:00", DEV, "create", "services", "team-a", "collector", ip="203.0.113.5"),
        event("08:58:00", DEV, "create", "configmaps", "team-a", "notes", ip="203.0.113.5", level="Request",
              requestObject=owned("SYNTHETIC%UNSAFE/NAME")),
        event("09:00:00", GC, "get", "services", "team-a", "collector:80", "proxy"),
        event("09:03:00", GC, "patch", "configmaps", "team-b", "cache"),
        event("09:05:00", GC, "list", "secrets", ip=CLUSTER_POD),
        event("09:06:00", GC, "get", "secrets", "payments", "db", ip=CLUSTER_POD),
        event("09:08:00", GC, "patch", "deployments", "payments", "api", ip=CLUSTER_POD),
    ]


def healthy() -> list[dict[str, Any]]:
    return [
        event("08:00:00", GC, "delete", "pods", "team-b", "job-1"),
        event("08:01:00", DEV, "get", "services", "team-a", "web:80", "proxy", ip="203.0.113.5"),
        event("08:02:00", DEV, "create", "configmaps", "team-a", "notes", ip="203.0.113.5", level="Request",
              requestObject=owned("web-5d4f")),
        event("09:00:00", GC, "list", "secrets"),
    ]


def main() -> None:
    FIX.mkdir(exist_ok=True)
    for name, events in (("audit_compromised", compromised()), ("audit_healthy", healthy())):
        (FIX / f"{name}.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events))
    crafted = owned("SYNTHETIC%UNSAFE/NAME")
    crafted["metadata"] |= {"creationTimestamp": "2026-12-10T08:58:00Z", "managedFields": [{"manager": "kubectl"}]}
    items = {"apiVersion": "v1", "kind": "List", "items": [crafted, owned("web-5d4f")]}
    (FIX / "objects.json").write_text(json.dumps(items, indent=2) + "\n")


if __name__ == "__main__":
    main()
