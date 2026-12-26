#!/usr/bin/env python3
"""Audit Cluster API Provider Azure (CAPZ) identities for the December 2026 flaws.

On 18 December 2026 four CAPZ advisories went public. Each lets someone who can
write an ``AzureClusterIdentity`` (or a cluster that references one) get Azure
credentials they should not have: ``spec.certPath`` reads any file in the
controller pod (CVE-2026-153059), ``spec.clientSecret`` points at a Secret in
another namespace (CVE-2026-153060), ``spec.userAssignedIdentityCredentialsPath``
reuses another identity's cached credential (CVE-2026-153061), and
``spec.allowedNamespaces`` is skipped by some controllers (CVE-2026-150035).

Upgrading the controller fixes the code, but it does not tell you whether an
identity in the cluster already uses one of these routes. This tool reads the
exported objects (``kubectl get ... -o yaml``) as data and reports them, with
the controller version, the namespace rules and who may write identities.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

SEVERITIES = ("info", "low", "medium", "high")
IDENTITY_KIND = "AzureClusterIdentity"
INFRA_GROUP = "infrastructure.cluster.x-k8s.io"
# First fixed patch release on each supported line (all four advisories).
FIXED = {(1, 26): (1, 26, 3), (1, 27): (1, 27, 2), (1, 28): (1, 28, 2)}
FIRST_UNAFFECTED_LINE = (1, 29)
CONTROLLER_IMAGE = re.compile(r"cluster-api-azure-controller(?:-[a-z0-9]+)?:v?(\d+)\.(\d+)\.(\d+)")
WRITE_VERBS = {"create", "update", "patch", "*"}
DEFAULT_ALLOWED_ROLES = {"cluster-admin", "capz-manager-role"}
EXTENSIONS = (".yaml", ".yml", ".json")
# Per CVE-2026-150035 these two controllers already checked allowedNamespaces.
ENFORCING_KINDS = {"AzureCluster", "AzureManagedControlPlane"}


@dataclass
class Finding:
    severity: str
    rule: str
    path: str
    object: str
    message: str


@dataclass
class Obj:
    kind: str
    name: str
    namespace: str
    body: dict[str, Any]
    path: str

    @property
    def ref(self) -> str:
        return f"{self.kind} {self.namespace + '/' if self.namespace else ''}{self.name}"

    @property
    def spec(self) -> dict[str, Any]:
        s = self.body.get("spec")
        return s if isinstance(s, dict) else {}


@dataclass
class Inventory:
    objects: list[Obj] = field(default_factory=list)
    errors: list[Finding] = field(default_factory=list)
    files: int = 0

    def of(self, kind: str) -> list[Obj]:
        return [o for o in self.objects if o.kind == kind]


def parse_version(text: str) -> tuple[int, int, int] | None:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?", text.strip())
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def version_is_fixed(v: tuple[int, int, int]) -> bool:
    if v[:2] >= FIRST_UNAFFECTED_LINE:
        return True
    fixed = FIXED.get(v[:2])
    return fixed is not None and v >= fixed


def fmt(v: tuple[int, int, int]) -> str:
    return "v" + ".".join(map(str, v))


def find_files(paths: Iterable[str]) -> list[Path]:
    out: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir():
            out.extend(sorted(f for f in p.rglob("*") if f.is_file() and f.suffix in EXTENSIONS))
        elif p.is_file():
            out.append(p)
        else:
            raise FileNotFoundError(str(p))
    return out


def _flatten(doc: Any) -> Iterable[dict[str, Any]]:
    if not isinstance(doc, dict):
        return
    if isinstance(doc.get("items"), list) and str(doc.get("kind", "")).endswith("List"):
        for item in doc["items"]:
            yield from _flatten(item)
    elif doc.get("kind"):
        yield doc


def load(paths: Iterable[str]) -> Inventory:
    inv = Inventory()
    for f in find_files(paths):
        inv.files += 1
        try:
            docs = list(yaml.safe_load_all(f.read_text(encoding="utf-8")))
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            first = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
            inv.errors.append(Finding("low", "parse-error", str(f), "-", f"could not parse: {first}"))
            continue
        for doc in docs:
            for d in _flatten(doc):
                raw = d.get("metadata")
                meta: dict[str, Any] = raw if isinstance(raw, dict) else {}
                inv.objects.append(Obj(str(d["kind"]), str(meta.get("name", "?")),
                                       str(meta.get("namespace") or ""), d, str(f)))
    return inv


def controller_versions(inv: Inventory) -> list[tuple[Obj, tuple[int, int, int], str]]:
    found = []
    for o in inv.of("Deployment"):
        template = o.spec.get("template")
        pod = template.get("spec") if isinstance(template, dict) else None
        pod = pod if isinstance(pod, dict) else {}
        for c in (pod.get("containers") or []) + (pod.get("initContainers") or []):
            image = str(c.get("image", "")) if isinstance(c, dict) else ""
            m = CONTROLLER_IMAGE.search(image)
            if m:
                found.append((o, (int(m[1]), int(m[2]), int(m[3])), image))
    return found


def namespace_allowed(identity: Obj, ns: str, ns_labels: dict[str, dict[str, str]]) -> bool | None:
    """True/False if decidable, None if a selector needs labels we do not have."""
    allowed = identity.spec.get("allowedNamespaces")
    if allowed is None:
        return False
    if not isinstance(allowed, dict) or not allowed:
        return True  # {} admits every namespace
    names = allowed.get("list")
    if names:  # list takes precedence over selector
        return ns in names
    selector = allowed.get("selector")
    if isinstance(selector, dict):
        if selector.get("matchExpressions"):
            return None
        want = selector.get("matchLabels") or {}
        if ns not in ns_labels:
            return None
        return all(ns_labels[ns].get(k) == v for k, v in want.items())
    return False


class Auditor:
    def __init__(self, inv: Inventory, version: tuple[int, int, int] | None = None,
                 allowed_roles: set[str] | None = None) -> None:
        self.inv = inv
        self.findings: list[Finding] = list(inv.errors)
        self.allowed_roles = DEFAULT_ALLOWED_ROLES | (allowed_roles or set())
        self.version_note = ""
        self.patched: bool | None = None
        if version is not None:
            self.patched = version_is_fixed(version)
            self.version_note = f"controller {fmt(version)} (from --capz-version)"
        self._check_controllers(version is None)

    def add(self, sev: str, rule: str, obj: Obj, msg: str) -> None:
        self.findings.append(Finding(sev, rule, obj.path, obj.ref, msg))

    def cve_severity(self) -> str:
        """High until a patched controller is known; low once it is."""
        return "low" if self.patched else "high"

    def suffix(self) -> str:
        if self.patched:
            return f"; {self.version_note} is patched, but review who set this and rotate what it could reach"
        if self.patched is False:
            return f"; {self.version_note} is vulnerable"
        return "; controller version unknown (add its Deployment or use --capz-version)"

    # --- controller -------------------------------------------------------
    def _check_controllers(self, use_found: bool) -> None:
        versions = controller_versions(self.inv)
        for obj, v, image in versions:
            if version_is_fixed(v):
                continue
            if v[:2] in FIXED:
                fix = f"upgrade to {fmt(FIXED[v[:2]])} or later"
            else:
                fix = "this release line gets no fix; move to v1.26.3, v1.27.2, v1.28.2 or newer"
            self.add("high", "vulnerable-controller", obj,
                     f"image {image} is affected by CVE-2026-150035, -153059, -153060 and -153061; {fix}")
        if use_found and versions:
            vs = [v for _, v, _ in versions]
            oldest = min(vs)
            self.patched = all(version_is_fixed(v) for v in vs)
            self.version_note = f"controller {fmt(oldest)}"

    # --- identities -------------------------------------------------------
    def check_identities(self) -> None:
        cred_paths: dict[str, list[Obj]] = {}
        for ident in self.inv.of(IDENTITY_KIND):
            spec = ident.spec
            itype = str(spec.get("type", ""))
            cert = spec.get("certPath")
            if cert:
                self.add(self.cve_severity(), "cert-path", ident,
                         f"spec.certPath '{cert}' makes the controller read a file from its own pod and copy it "
                         f"into a Secret (CVE-2026-153059). Prefer a certificate Secret via spec.clientSecret"
                         + self.suffix())
            secret = spec.get("clientSecret")
            if isinstance(secret, dict):
                sns = str(secret.get("namespace") or "")
                if sns and sns != ident.namespace:
                    self.add(self.cve_severity(), "cross-namespace-secret", ident,
                             f"spec.clientSecret reads Secret {sns}/{secret.get('name', '?')} from outside the "
                             f"identity's namespace '{ident.namespace}' (CVE-2026-153060). "
                             f"allowedNamespaces does not close this" + self.suffix())
            cpath = spec.get("userAssignedIdentityCredentialsPath")
            if cpath:
                cred_paths.setdefault(str(cpath), []).append(ident)
                self.add(self.cve_severity(), "credentials-path", ident,
                         f"type {itype or '?'} reads credentials file '{cpath}'; on an unpatched controller any "
                         f"identity can reuse another's cached credential (CVE-2026-153061)" + self.suffix())
            allowed = spec.get("allowedNamespaces", None)
            if isinstance(allowed, dict) and not allowed:
                self.add("medium", "all-namespaces", ident,
                         "allowedNamespaces: {} lets clusters in every namespace use this identity; "
                         "list the tenant namespaces instead")
            if itype == "ManualServicePrincipal":
                self.add("info", "deprecated-type", ident,
                         "type ManualServicePrincipal is deprecated and behaves as ServicePrincipal")
        if len(cred_paths) > 1:
            names = ", ".join(sorted(o.ref for objs in cred_paths.values() for o in objs))
            first = next(iter(cred_paths.values()))[0]
            self.add("medium", "shared-credentials-mount", first,
                     f"{len(cred_paths)} different managed identity credential files are in use ({names}). "
                     "The advisory says to mount at most one per controller manager; allow-listing "
                     "directories does not stop a user who can write identities")

    # --- references -------------------------------------------------------
    def check_references(self) -> None:
        idents = {(o.namespace, o.name): o for o in self.inv.of(IDENTITY_KIND)}
        ns_labels: dict[str, dict[str, str]] = {}
        for ns in self.inv.of("Namespace"):
            labels = ns.body.get("metadata", {}).get("labels") or {}
            ns_labels[ns.name] = {str(k): str(v) for k, v in labels.items()}
            ns_labels[ns.name].setdefault("kubernetes.io/metadata.name", ns.name)
        for o in self.inv.objects:
            ref = o.spec.get("identityRef")
            if not isinstance(ref, dict) or ref.get("kind", IDENTITY_KIND) != IDENTITY_KIND:
                continue
            target_ns = str(ref.get("namespace") or o.namespace)
            target = idents.get((target_ns, str(ref.get("name", ""))))
            label = f"{target_ns}/{ref.get('name', '?')}"
            if target is None:
                self.add("info", "identity-not-found", o,
                         f"identityRef {label} is not in the input; export all AzureClusterIdentity objects")
                continue
            ok = namespace_allowed(target, o.namespace, ns_labels)
            if ok is None:
                self.add("info", "selector-unchecked", o,
                         f"identity {label} admits namespaces by label selector; add Namespace objects "
                         "to check whether '" + o.namespace + "' matches")
            elif not ok:
                checked = o.kind in ENFORCING_KINDS
                sev = "medium" if checked and not self.patched else self.cve_severity()
                why = (f"The {o.kind} controller refuses this, but other CAPZ controllers did not check "
                       "allowedNamespaces before the fix (CVE-2026-150035), and the reference shows an attempt"
                       if checked else
                       f"The {o.kind} controller did not enforce allowedNamespaces before the fix (CVE-2026-150035)")
                self.add(sev, "namespace-not-allowed", o,
                         f"uses identity {label}, whose allowedNamespaces does not admit namespace "
                         f"'{o.namespace}'. {why}" + self.suffix())

    # --- RBAC -------------------------------------------------------------
    def check_rbac(self) -> None:
        bindings: dict[tuple[str, str, str], list[str]] = {}
        for b in self.inv.of("RoleBinding") + self.inv.of("ClusterRoleBinding"):
            rr = b.body.get("roleRef") or {}
            scope = b.namespace if rr.get("kind") == "Role" else ""
            subjects = [f"{s.get('kind')}:{str(s['namespace']) + '/' if s.get('namespace') else ''}{s.get('name')}"
                        for s in (b.body.get("subjects") or []) if isinstance(s, dict)]
            bindings.setdefault((str(rr.get("kind")), scope, str(rr.get("name"))), []).extend(subjects)
        for role in self.inv.of("Role") + self.inv.of("ClusterRole"):
            if role.name in self.allowed_roles:
                continue
            for rule in role.body.get("rules") or []:
                if not isinstance(rule, dict):
                    continue
                groups = set(rule.get("apiGroups") or [])
                resources = set(rule.get("resources") or [])
                verbs = set(rule.get("verbs") or [])
                if not (groups & {INFRA_GROUP, "*"}) or not (resources & {"azureclusteridentities", "*"}):
                    continue
                if rule.get("resourceNames"):
                    continue
                hit = sorted(verbs & WRITE_VERBS)
                if not hit:
                    continue
                scope = role.namespace if role.kind == "Role" else ""
                subs = bindings.get((role.kind, scope, role.name), [])
                who = f"bound to {', '.join(subs)}" if subs else "no binding in the input"
                self.add("medium", "identity-writers", role,
                         f"grants {'/'.join(hit)} on azureclusteridentities ({who}). The advisories' "
                         "interim fix is to let only cluster admins write identities")
                break

    def run(self) -> list[Finding]:
        self.check_identities()
        self.check_references()
        self.check_rbac()
        order = {s: i for i, s in enumerate(SEVERITIES)}
        self.findings.sort(key=lambda f: (-order[f.severity], f.rule, f.path, f.object))
        return self.findings


def render_text(findings: list[Finding], inv: Inventory, note: str) -> str:
    lines = [f"Scanned {inv.files} file(s), {len(inv.of(IDENTITY_KIND))} AzureClusterIdentity object(s)"
             + (f", {note}." if note else ", controller version unknown.")]
    width = max([len(f.rule) for f in findings] + [10])
    for f in findings:
        lines.append(f"{f.severity.upper():<6} {f.rule:<{width}} {f.object} ({f.path})")
        lines.append(f"       {f.message}")
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
    lines.append("Summary: " + ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES)))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Audit CAPZ AzureClusterIdentity objects, references, RBAC and controller version "
                    "for CVE-2026-150035, -153059, -153060 and -153061.")
    ap.add_argument("paths", nargs="+", help="YAML/JSON files or folders (kubectl get ... -o yaml output)")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                    help="exit 1 if a finding is at or above this severity (default: medium)")
    ap.add_argument("--capz-version", metavar="X.Y.Z", help="controller version, if its Deployment is not in the input")
    ap.add_argument("--allow-role", action="append", default=[], metavar="NAME",
                    help="Role/ClusterRole name that may write identities (repeatable)")
    ap.add_argument("--ignore", action="append", default=[], metavar="RULE", help="skip a rule (repeatable)")
    args = ap.parse_args(argv)
    version = None
    if args.capz_version:
        version = parse_version(args.capz_version)
        if version is None:
            print(f"error: --capz-version '{args.capz_version}' is not X.Y.Z", file=sys.stderr)
            return 2
    try:
        inv = load(args.paths)
    except FileNotFoundError as exc:
        print(f"error: no such file or folder: {exc}", file=sys.stderr)
        return 2
    auditor = Auditor(inv, version, set(args.allow_role))
    findings = [f for f in auditor.run() if f.rule not in set(args.ignore)]
    if args.json:
        print(json.dumps({"scanned": inv.files, "controller": auditor.version_note or None,
                          "patched": auditor.patched, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(render_text(findings, inv, auditor.version_note))
    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
