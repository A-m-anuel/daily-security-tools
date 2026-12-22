"""Write the synthetic fixtures used by the tests and README examples.

Account IDs, organisation names and numeric IDs are made up.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

ACCOUNT = "111122223333"
GH = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
GL = f"arn:aws:iam::{ACCOUNT}:oidc-provider/gitlab.com"
GOOD_SUB = "repo:acme@1001/payments@2002:environment:production"


def policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def oidc(provider: str, condition: dict[str, Any] | None = None) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": "Allow", "Principal": {"Federated": provider},
                                 "Action": "sts:AssumeRoleWithWebIdentity"}
    if condition is not None:
        statement["Condition"] = condition
    return statement


def github(operator: str, sub: str | list[str]) -> dict[str, Any]:
    condition: dict[str, Any] = {
        "StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}
    condition.setdefault(operator, {})["token.actions.githubusercontent.com:sub"] = sub
    return oidc(GH, condition)


def role(name: str, document: dict[str, Any], encode: bool = False) -> dict[str, Any]:
    return {"RoleName": name, "Arn": f"arn:aws:iam::{ACCOUNT}:role/{name}",
            "AssumeRolePolicyDocument": quote(json.dumps(document)) if encode else document}


def cred(name: str, subject: str, **extra: Any) -> dict[str, Any]:
    return {"name": name, "issuer": "https://token.actions.githubusercontent.com",
            "subject": subject, "audiences": ["api://AzureADTokenExchange"], **extra}


CLEAN_ROLES = [
    role("deploy-prod", policy(github("StringEquals", GOOD_SUB))),
    role("gitlab-deploy", policy(oidc(GL, {"StringEquals": {
        "gitlab.com:aud": "sts.amazonaws.com",
        "gitlab.com:sub": "project_path:acme/infra:ref_type:branch:ref:main",
        "gitlab.com:project_id": "67890"}}))),
    role("ecs-task", policy({"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                             "Action": "sts:AssumeRole"})),
]

RISKY_ROLES = [
    role("ci-any-github", policy(oidc(GH, {"StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}})), encode=True),
    role("ci-org-wide", policy(github("StringLike", "repo:acme/*"))),
    role("ci-any-owner", policy(github("StringLike", "repo:*/payments:*"))),
    role("ci-pr", policy(github("StringEquals", "repo:acme@1001/web@2003:pull_request"))),
    role("ci-literal", policy(github("StringEquals", "repo:acme@1001/web@2003:*"))),
    role("deploy-backdoored", policy(
        github("StringEquals", GOOD_SUB),
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"})),
    role("gitlab-group", policy(oidc(GL, {"StringLike": {
        "gitlab.com:sub": "project_path:acme/*:ref_type:branch:ref:main"}}))),
    role("org-shared", policy({"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole",
                               "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}})),
]

CLEAN_CREDS = [cred("prod-env", GOOD_SUB)]

RISKY_CREDS = [
    cred("prod-env", GOOD_SUB),
    cred("wfx-ci-3", "repo:evil-user/loot:ref:refs/heads/main"),
    cred("pr-builds", "repo:acme@1001/payments@2002:pull-request"),
    {"name": "flex-all", "issuer": "https://token.actions.githubusercontent.com",
     "audiences": ["api://AzureADTokenExchange"],
     "claimsMatchingExpression": {"value": "claims['sub'] matches 'repo:acme/*'",
                                  "languageVersion": 1}},
]


def write(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "aws-clean.json": {"RoleDetailList": CLEAN_ROLES},
        "aws-risky.json": {"RoleDetailList": RISKY_ROLES},
        "azure-clean.json": CLEAN_CREDS,
        "azure-risky.json": RISKY_CREDS,
    }
    for name, content in files.items():
        (directory / name).write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    write(Path(__file__).parent / "fixtures")
