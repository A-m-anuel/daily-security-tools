from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent)]

import make_fixtures as mk  # noqa: E402
import oidc_trust_audit as ota  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def audit(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    def run(data: Any, *args: str) -> tuple[int, list[dict[str, Any]]]:
        path = tmp_path / "in.json"
        path.write_text(json.dumps(data))
        code = ota.main(["--json", str(path), *args])
        out = capsys.readouterr().out
        return code, json.loads(out)["findings"] if out else []
    return run


def rules(findings: list[dict[str, Any]]) -> set[str]:
    return {f["rule"] for f in findings}


def by_target(findings: list[dict[str, Any]], target: str) -> set[str]:
    return {f["rule"] for f in findings if f["target"].startswith(target)}


@pytest.mark.parametrize(("platform", "pattern", "wild", "expected"), [
    (ota.GITHUB, "repo:acme@1/app@2:ref:refs/heads/main", False, []),
    (ota.GITHUB, "repo:acme/app:ref:refs/heads/main", False, ["mutable-owner"]),
    (ota.GITHUB, "repo:acme@1/*", True, ["sub-any-repo"]),
    (ota.GITHUB, "repo:acme@1/app@2:*", True, ["sub-any-ref"]),
    (ota.GITHUB, "repo:acme@1/app@2", True, ["sub-any-ref"]),
    (ota.GITHUB, "repo:ac*/app:ref:refs/heads/main", True, ["sub-any-owner"]),
    (ota.GITHUB, "repo:*", True, ["sub-any-owner"]),
    (ota.GITHUB, "*", True, ["sub-any-owner"]),
    (ota.GITHUB, "repo:acme@1/app@2:environment:prod", True, []),
    (ota.GITHUB, "repo:acme@1/app@2:pull_request", False, ["pull-request-trust"]),
    (ota.GITHUB, "repo:acme@1/app@2:*", False, ["literal-wildcard"]),
    (ota.GITLAB, "project_path:g/p:ref_type:branch:ref:main", False, []),
    (ota.GITLAB, "project_path:g/p:ref_type:branch:ref:*", True, ["sub-any-ref"]),
    (ota.GITLAB, "project_path:g/*:ref_type:branch:ref:main", True, ["sub-any-repo"]),
    (ota.GITLAB, "project_path:*:ref_type:branch:ref:main", True, ["sub-any-owner"]),
    (ota.GITLAB, "project_id:*:ref_type:branch:ref:main", True, ["sub-any-owner"]),
    (ota.GITLAB, "job_project_path:g/p:ref_type:branch:ref:main", False, ["cross-project-mr"]),
    (ota.OTHER, "*", True, ["sub-any-owner"]),
    (ota.OTHER, "system:serviceaccount:ns:sa", False, []),
])
def test_classify_subject(platform: str, pattern: str, wild: bool, expected: list[str]) -> None:
    assert [r for r, _, _ in ota.classify_subject(platform, pattern, wild)] == expected


@pytest.mark.parametrize(("issuer", "platform"), [
    ("arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com", ota.GITHUB),
    ("https://token.actions.githubusercontent.com/", ota.GITHUB),
    ("https://token.actions.githubusercontent.com/my-enterprise", ota.GITHUB),
    ("arn:aws:iam::1:oidc-provider/gitlab.com", ota.GITLAB),
    ("https://gitlab.example.com", ota.GITLAB),
    ("https://oidc.eks.eu-west-1.amazonaws.com/id/ABC", ota.OTHER),
])
def test_platform_of(issuer: str, platform: str) -> None:
    assert ota.platform_of(issuer) == platform


def test_clean_fixtures_pass(capsys: pytest.CaptureFixture[str]) -> None:
    code = ota.main([str(FIXTURES / "aws-clean.json"), str(FIXTURES / "azure-clean.json"),
                     "--fail-on", "low"])
    assert code == 0
    assert "0 finding(s)" in capsys.readouterr().out


def test_risky_aws_fixture(capsys: pytest.CaptureFixture[str]) -> None:
    code = ota.main(["--json", str(FIXTURES / "aws-risky.json")])
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert code == 1
    assert by_target(findings, "ci-any-github") == {"no-sub"}
    assert by_target(findings, "ci-org-wide") == {"sub-any-repo", "mutable-owner"}
    assert by_target(findings, "ci-any-owner") == {"sub-any-owner"}
    assert by_target(findings, "ci-pr") == {"pull-request-trust"}
    assert by_target(findings, "ci-literal") == {"literal-wildcard"}
    assert by_target(findings, "deploy-backdoored statement 2") == {"wildcard-principal"}
    assert by_target(findings, "deploy-backdoored statement 1") == set()
    assert by_target(findings, "gitlab-group") == {"sub-any-repo", "no-aud"}
    org = [f for f in findings if f["target"].startswith("org-shared")]
    assert [(f["rule"], f["severity"]) for f in org] == [("wildcard-principal", "medium")]


def test_risky_azure_fixture(capsys: pytest.CaptureFixture[str]) -> None:
    code = ota.main(["--json", str(FIXTURES / "azure-risky.json"),
                     "--allow-repo", "acme/payments"])
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert code == 1
    assert by_target(findings, "federated credential prod-env") == set()
    assert by_target(findings, "federated credential wfx-ci-3") == {
        "wfx-credential", "repo-not-allowed", "mutable-owner"}
    assert by_target(findings, "federated credential pr-builds") == {"pull-request-trust"}
    assert by_target(findings, "federated credential flex-all") == {
        "sub-any-repo", "flex-no-id", "mutable-owner"}


def test_backdoor_is_critical(audit) -> None:
    code, findings = audit(mk.policy({"Effect": "Allow", "Principal": {"AWS": ["*"]},
                                      "Action": ["sts:AssumeRole", "sts:TagSession"]}))
    assert code == 1
    assert [(f["rule"], f["severity"]) for f in findings] == [("wildcard-principal", "critical")]


def test_deny_and_unrelated_actions_ignored(audit) -> None:
    code, findings = audit(mk.policy(
        {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}))
    assert (code, findings) == (0, [])


def test_not_principal(audit) -> None:
    _, findings = audit(mk.policy({"Effect": "Allow", "NotPrincipal": {"AWS": "arn:aws:iam::1:root"},
                                   "Action": "sts:AssumeRole"}))
    assert rules(findings) == {"not-principal"}


def test_negative_operator_does_not_scope(audit) -> None:
    _, findings = audit(mk.policy(mk.oidc(mk.GH, {
        "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
        "StringNotLike": {"token.actions.githubusercontent.com:sub": "repo:evil/*"}})))
    assert rules(findings) == {"no-sub"}


def test_for_any_value_like_list(audit) -> None:
    _, findings = audit(mk.policy(mk.oidc(mk.GH, {
        "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
        "ForAnyValue:StringLike": {"token.actions.githubusercontent.com:sub": [
            "repo:acme@1/app@2:environment:prod", "repo:acme@1/*"]}})))
    assert rules(findings) == {"sub-any-repo"}


def test_gitlab_project_id_pin_scopes(audit) -> None:
    _, findings = audit(mk.policy(mk.oidc(mk.GL, {"StringEquals": {
        "gitlab.com:aud": "sts.amazonaws.com", "gitlab.com:project_id": "42"}})))
    assert findings == []


def test_gitlab_namespace_only(audit) -> None:
    _, findings = audit(mk.policy(mk.oidc(mk.GL, {"StringEquals": {
        "gitlab.com:aud": "sts.amazonaws.com", "gitlab.com:namespace_id": "7"}})))
    assert rules(findings) == {"sub-any-repo"}


def test_unknown_issuer_and_allow(audit) -> None:
    provider = "arn:aws:iam::1:oidc-provider/ci.example.org"
    doc = mk.policy(mk.oidc(provider, {"StringEquals": {"ci.example.org:aud": "x",
                                                        "ci.example.org:sub": "job:1"}}))
    assert rules(audit(doc)[1]) == {"unknown-issuer"}
    assert audit(doc, "--allow-issuer", "ci.example.org") == (0, [])


def test_saml_and_eks_service_account(audit) -> None:
    eks = "oidc.eks.eu-west-1.amazonaws.com/id/ABC"
    doc = mk.policy(
        {"Effect": "Allow", "Principal": {"Federated": "arn:aws:iam::1:saml-provider/Okta"},
         "Action": "sts:AssumeRoleWithSAML"},
        mk.oidc(f"arn:aws:iam::1:oidc-provider/{eks}", {"StringEquals": {
            f"{eks}:aud": "sts.amazonaws.com", f"{eks}:sub": "system:serviceaccount:app:api"}}))
    assert audit(doc, "--allow-issuer", eks) == (0, [])


def test_allow_repo_strips_ids(audit) -> None:
    doc = mk.policy(mk.github("StringEquals", "repo:Acme@1/Web@2:environment:prod"))
    assert audit(doc, "--allow-repo", "acme/web") == (0, [])
    assert rules(audit(doc, "--allow-repo", "acme/api")[1]) == {"repo-not-allowed"}


def test_input_shapes(audit) -> None:
    doc = mk.policy(mk.oidc(mk.GH))
    for data in (doc, {"Role": mk.role("r", doc)}, {"Roles": [mk.role("r", doc, encode=True)]},
                 [mk.role("r", doc)]):
        assert rules(audit(data)[1]) == {"no-sub", "no-aud"}
    assert rules(audit({"value": [mk.cred("wfx-ci-1", mk.GOOD_SUB)]})[1]) == {"wfx-credential"}


def test_ignore_and_fail_on(audit) -> None:
    doc = mk.policy(mk.github("StringLike", "repo:acme@1/app@2:*"))
    code, findings = audit(doc)
    assert code == 1 and rules(findings) == {"sub-any-ref"}
    assert audit(doc, "--fail-on", "high")[0] == 0
    assert audit(doc, "--ignore", "sub-any-ref") == (0, [])


def test_azure_audience_and_issuer(audit) -> None:
    creds = [mk.cred("a", mk.GOOD_SUB, audiences=["api://other"]),
             {"name": "b", "issuer": "https://ci.example.org", "subject": "x",
              "audiences": ["api://AzureADTokenExchange"]}]
    _, findings = audit(creds)
    assert {(f["target"], f["rule"]) for f in findings} == {
        ("federated credential a", "aud-nonstandard"), ("federated credential b", "unknown-issuer")}


def test_flexible_with_ids_ok(audit) -> None:
    expression = ("claims['sub'] matches 'repo:acme@1/app@2:*' and claims['repository_id'] eq '2'")
    cred = {"name": "flex", "issuer": "https://token.actions.githubusercontent.com",
            "audiences": ["api://AzureADTokenExchange"],
            "claimsMatchingExpression": {"value": expression, "languageVersion": 1}}
    assert rules(audit([cred])[1]) == {"sub-any-ref"}


@pytest.mark.parametrize("content", ['{"foo": 1}', "[1, 2]", "not json", '"text"',
                                     '{"RoleDetailList": [{"RoleName": "x", '
                                     '"AssumeRolePolicyDocument": "%7Bbad"}]}'])
def test_bad_input_is_error(tmp_path: Path, content: str,
                            capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "bad.json"
    path.write_text(content)
    assert ota.main([str(path)]) == 2
    assert "error:" in capsys.readouterr().err


def test_fixtures_are_current(tmp_path: Path) -> None:
    mk.write(tmp_path)
    for path in tmp_path.iterdir():
        assert path.read_text() == (FIXTURES / path.name).read_text(), path.name
