"""Tests for capz_identity_audit. No network; fixtures are synthetic exports."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import capz_identity_audit as cia  # noqa: E402

FIX = HERE / "fixtures"


def audit(*paths: Path | str, version: str | None = None) -> list[cia.Finding]:
    inv = cia.load([str(p) for p in paths])
    v = cia.parse_version(version) if version else None
    return cia.Auditor(inv, v).run()


def by_rule(findings: list[cia.Finding]) -> dict[str, list[cia.Finding]]:
    out: dict[str, list[cia.Finding]] = {}
    for f in findings:
        out.setdefault(f.rule, []).append(f)
    return out


def write(tmp_path: Path, text: str, name: str = "objs.yaml") -> Path:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


IDENT = """
apiVersion: infrastructure.cluster.x-k8s.io/v1beta1
kind: AzureClusterIdentity
metadata: {{name: {name}, namespace: {ns}}}
spec:
{spec}
"""


def ident(name: str, ns: str, spec: str) -> str:
    return IDENT.format(name=name, ns=ns, spec="\n".join("  " + line for line in spec.strip().splitlines()))


@pytest.mark.parametrize("version,fixed", [
    ("1.25.9", False), ("1.26.2", False), ("1.26.3", True), ("1.27.1", False), ("v1.27.2", True),
    ("1.28.0", False), ("1.28.2", True), ("1.29.0", True), ("1.18.4", False),
])
def test_version_is_fixed(version: str, fixed: bool) -> None:
    v = cia.parse_version(version)
    assert v is not None and cia.version_is_fixed(v) is fixed


def test_vulnerable_fixture_finds_every_route() -> None:
    rules = by_rule(audit(FIX / "vulnerable"))
    assert {k: len(v) for k, v in rules.items()} == {
        "cert-path": 1, "credentials-path": 2, "cross-namespace-secret": 1, "namespace-not-allowed": 1,
        "vulnerable-controller": 1, "all-namespaces": 1, "identity-writers": 1,
        "shared-credentials-mount": 1, "identity-not-found": 1,
    }
    assert rules["cert-path"][0].severity == "high"
    assert rules["cert-path"][0].object == "AzureClusterIdentity team-b/tenant-cert"
    assert "upgrade to v1.27.2" in rules["vulnerable-controller"][0].message
    assert "Group:tenant-developers" in rules["identity-writers"][0].message
    # AzureCluster's own controller refused this already, so medium not high.
    nna = rules["namespace-not-allowed"][0]
    assert nna.object == "AzureCluster team-b/b-cluster" and nna.severity == "medium"


def test_safe_fixture_is_clean() -> None:
    assert audit(FIX / "safe") == []


def test_patched_version_lowers_cve_findings(tmp_path: Path) -> None:
    p = write(tmp_path, ident("c", "t", "type: ServicePrincipalCertificate\ncertPath: /etc/x/c.pem\n"
                                      "allowedNamespaces: {list: [t]}"))
    assert [f.severity for f in audit(p)] == ["high"]            # unknown version
    assert [f.severity for f in audit(p, version="1.28.2")] == ["low"]
    assert [f.severity for f in audit(p, version="1.28.1")] == ["high"]
    assert "version unknown" in audit(p)[0].message


def test_same_namespace_secret_is_fine(tmp_path: Path) -> None:
    p = write(tmp_path, ident("s", "t", "type: ServicePrincipal\nclientSecret: {name: s, namespace: t}\n"
                                      "allowedNamespaces: {list: [t]}"))
    assert audit(p) == []
    p2 = write(tmp_path, ident("s", "t", "type: ServicePrincipal\nclientSecret: {name: s}\n"
                                       "allowedNamespaces: {list: [t]}"), "b.yaml")
    assert audit(p2) == []


def test_nil_allowed_namespaces_rejects_and_other_kinds_are_high(tmp_path: Path) -> None:
    text = ident("i", "capz", "type: WorkloadIdentity") + """---
apiVersion: infrastructure.cluster.x-k8s.io/v1beta1
kind: AzureMachinePool
metadata: {name: mp, namespace: team-x}
spec:
  identityRef: {kind: AzureClusterIdentity, name: i, namespace: capz}
"""
    f = audit(write(tmp_path, text))
    assert [(x.rule, x.severity) for x in f] == [("namespace-not-allowed", "high")]


def test_selector_needs_namespace_labels(tmp_path: Path) -> None:
    text = ident("i", "capz", "type: WorkloadIdentity\nallowedNamespaces:\n  selector:\n"
                              "    matchLabels: {tenant: yes}") + """---
apiVersion: infrastructure.cluster.x-k8s.io/v1beta1
kind: AzureCluster
metadata: {name: c, namespace: team-y}
spec:
  identityRef: {kind: AzureClusterIdentity, name: i, namespace: capz}
"""
    f = audit(write(tmp_path, text))
    assert [x.rule for x in f] == ["selector-unchecked"]
    ns = "---\napiVersion: v1\nkind: Namespace\nmetadata: {name: team-y, labels: {tenant: no}}\n"
    f2 = audit(write(tmp_path, text + ns, "b.yaml"))
    assert [x.rule for x in f2] == ["namespace-not-allowed"]


def test_list_beats_selector() -> None:
    o = cia.Obj(cia.IDENTITY_KIND, "i", "n", {"spec": {"allowedNamespaces": {
        "list": ["a"], "selector": {"matchLabels": {"x": "y"}}}}}, "-")
    assert cia.namespace_allowed(o, "a", {}) is True
    assert cia.namespace_allowed(o, "b", {"b": {"x": "y"}}) is False


def test_rbac_wildcards_and_allowlist(tmp_path: Path) -> None:
    text = """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: ops, namespace: team-z}
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cluster-admin}
rules:
  - {apiGroups: ["*"], resources: ["*"], verbs: ["*"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: pinned}
rules:
  - {apiGroups: ["*"], resources: ["*"], verbs: ["*"], resourceNames: [one]}
"""
    p = write(tmp_path, text)
    f = audit(p)
    assert [(x.rule, x.object) for x in f] == [("identity-writers", "Role team-z/ops")]
    assert "no binding in the input" in f[0].message
    inv = cia.load([str(p)])
    assert cia.Auditor(inv, None, {"ops"}).run() == []


def test_old_line_has_no_fix(tmp_path: Path) -> None:
    text = """apiVersion: apps/v1
kind: Deployment
metadata: {name: capz, namespace: capz-system}
spec:
  template:
    spec:
      containers:
        - {name: m, image: "registry.k8s.io/cluster-api-azure/cluster-api-azure-controller:v1.20.4@sha256:abc"}
"""
    f = audit(write(tmp_path, text))
    assert f[0].rule == "vulnerable-controller" and "gets no fix" in f[0].message


def test_json_input_list_and_parse_error(tmp_path: Path) -> None:
    data = {"kind": "List", "items": [{"apiVersion": "infrastructure.cluster.x-k8s.io/v1beta1",
                                       "kind": cia.IDENTITY_KIND, "metadata": {"name": "j", "namespace": "n"},
                                       "spec": {"type": "WorkloadIdentity", "allowedNamespaces": {}}}]}
    write(tmp_path, json.dumps(data), "list.json")
    write(tmp_path, "kind: [unclosed\n", "bad.yaml")
    rules = {(x.rule, x.severity) for x in audit(tmp_path)}
    assert rules == {("all-namespaces", "medium"), ("parse-error", "low")}


def test_cli_exit_codes_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert cia.main([str(FIX / "safe")]) == 0
    capsys.readouterr()
    assert cia.main([str(FIX / "vulnerable"), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["controller"] == "controller v1.27.1" and out["patched"] is False
    assert len(out["findings"]) == 10
    assert cia.main([str(FIX / "vulnerable"), "--fail-on", "high", "--ignore", "cert-path",
                     "--ignore", "credentials-path", "--ignore", "cross-namespace-secret",
                     "--ignore", "vulnerable-controller"]) == 0
    assert cia.main(["/nonexistent/path"]) == 2
    assert cia.main([str(FIX / "safe"), "--capz-version", "latest"]) == 2
