#!/usr/bin/env python3
"""Audit the cloud trust that CI pipelines get through OIDC.

Reads AWS IAM role trust policies and Azure (Entra ID) federated identity
credentials exported as JSON, and reports trust that lets more pipelines in
than intended: any repository, any branch or pull request, any principal at
all, or a backdoor credential such as those added in the November 2026 "wfx"
campaign. It reads files only and never calls a cloud API.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

SEVERITIES = ("low", "medium", "high", "critical")
GITHUB = "github"
GITLAB = "gitlab"
OTHER = "other"
GITHUB_HOST = "token.actions.githubusercontent.com"
AZURE_AUDIENCE = "api://AzureADTokenExchange"
WFX_NAME = re.compile(r"^wfx-ci-", re.IGNORECASE)
POSITIVE_OPS = ("stringequals", "stringequalsignorecase", "stringlike")
ASSUME_ACTIONS = ("sts:assumerole", "sts:assumerolewithwebidentity", "sts:*", "*")
NARROWING_KEYS = ("aws:principalorgid", "aws:principalaccount", "aws:principalarn",
                  "aws:sourceaccount", "aws:sourcearn", "aws:sourceorgid", "sts:externalid")


class InputError(Exception):
    """A file cannot be read as a supported export, so no verdict is possible."""


@dataclass
class Finding:
    severity: str
    rule: str
    source: str
    target: str
    subject: str
    message: str


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def platform_of(issuer: str) -> str:
    """Name the CI platform behind an issuer URL or IAM OIDC provider ARN."""
    host = issuer.split("oidc-provider/", 1)[-1]
    host = re.sub(r"^https?://", "", host).rstrip("/").lower()
    if host.split("/", 1)[0] == GITHUB_HOST:
        return GITHUB
    if "gitlab" in host.split("/", 1)[0]:
        return GITLAB
    return OTHER


def _has_wild(text: str, wild: bool) -> bool:
    return wild and ("*" in text or "?" in text)


def classify_subject(platform: str, pattern: str, wild: bool) -> list[tuple[str, str, str]]:
    """Return (rule, severity, message) tuples for one subject value or pattern.

    ``wild`` says whether ``*`` and ``?`` act as wildcards (StringLike, a
    flexible credential) or are literal characters (StringEquals, a plain
    Azure federated credential).
    """
    out: list[tuple[str, str, str]] = []
    if not wild and ("*" in pattern or "?" in pattern):
        out.append(("literal-wildcard", "low",
                    "'*' is literal here, so this trust never matches; "
                    "use StringLike, or a flexible credential in Azure"))
        return out
    if platform == GITHUB:
        match = re.match(r"^repo:([^/]*)/([^:]*)(?::(.*))?$", pattern)
        if not match:
            if _has_wild(pattern.split("/", 1)[0], wild):
                out.append(("sub-any-owner", "critical",
                            "matches repositories of any GitHub owner, including ones an attacker creates"))
            return out
        owner, repo, rest = match.group(1), match.group(2), match.group(3) or ""
        if _has_wild(owner, wild):
            out.append(("sub-any-owner", "critical",
                        "matches repositories of any GitHub owner, including ones an attacker creates"))
            return out
        if _has_wild(repo, wild):
            out.append(("sub-any-repo", "high",
                        f"any repository under '{owner}' gets this role, including a new or forgotten one"))
        elif not rest or _has_wild(rest, wild):
            out.append(("sub-any-ref", "medium",
                        "any branch, tag, environment or pull request of the repository gets this role"))
        elif rest in ("pull_request", "pull-request"):
            out.append(("pull-request-trust", "medium",
                        "pull request workflows get this role before any review or branch protection"))
        if "@" not in owner:
            out.append(("mutable-owner", "low",
                        "name-based subject; pin the numeric owner and repository IDs "
                        "(repo:owner@ID/repo@ID:...) so a renamed or re-registered name cannot match"))
        return out
    if platform == GITLAB:
        match = re.match(r"^(job_)?(project_path|project_id):([^:]*)(?::ref_type:([^:]*):ref:(.*))?$",
                         pattern)
        if not match:
            if _has_wild(pattern, wild) and pattern.lstrip("*?") != pattern:
                out.append(("sub-any-owner", "critical", "matches pipelines of any GitLab project"))
            return out
        job, kind, project, ref_type, ref = match.groups()
        if job:
            out.append(("cross-project-mr", "medium",
                        "job_project_* subjects can let merge request pipelines from another project in"))
        if _has_wild(project, wild):
            if kind == "project_id" or "/" not in project or project.startswith(("*", "?")):
                out.append(("sub-any-owner", "critical", "matches pipelines of any GitLab group or project"))
                return out
            out.append(("sub-any-repo", "high",
                        f"any project under '{project.rsplit('/', 1)[0]}' gets this role"))
        elif ref is None or _has_wild(ref or "", wild) or _has_wild(ref_type or "", wild):
            out.append(("sub-any-ref", "medium", "any branch or tag of the project gets this role"))
        return out
    if _has_wild(pattern, wild) and pattern.strip("*?") == "":
        out.append(("sub-any-owner", "critical", "subject matches every token from this issuer"))
    return out


def repo_of(platform: str, subject: str) -> str | None:
    """Return 'owner/repo' (IDs stripped) for an exact subject, else None."""
    if "*" in subject or "?" in subject:
        return None
    if platform == GITHUB:
        match = re.match(r"^repo:([^/@]+)(?:@\d+)?/([^:@]+)(?:@\d+)?(?::|$)", subject)
    elif platform == GITLAB:
        match = re.match(r"^(?:job_)?project_path:([^:]+)/([^/:]+)(?::|$)", subject)
    else:
        return None
    return f"{match.group(1)}/{match.group(2)}".lower() if match else None


class Auditor:
    def __init__(self, allow_repos: list[str], allow_issuers: list[str]) -> None:
        self.allow_repos = {r.lower() for r in allow_repos}
        self.allow_issuers = {i.rstrip("/").lower() for i in allow_issuers}
        self.findings: list[Finding] = []
        self.checked = 0

    def add(self, severity: str, rule: str, source: str, target: str, subject: str,
            message: str) -> None:
        self.findings.append(Finding(severity, rule, source, target, subject, message))

    def check_subjects(self, platform: str, subjects: list[tuple[str, bool]], source: str,
                       target: str) -> None:
        for subject, wild in subjects:
            for rule, severity, message in classify_subject(platform, subject, wild):
                self.add(severity, rule, source, target, subject, message)
            repo = repo_of(platform, subject)
            if self.allow_repos and repo and repo not in self.allow_repos:
                self.add("high", "repo-not-allowed", source, target, subject,
                         f"trusts {repo}, which is not in --allow-repo")

    # ---- AWS -------------------------------------------------------------
    def audit_role(self, source: str, name: str, document: Any) -> None:
        if isinstance(document, str):
            try:
                document = json.loads(unquote(document))
            except json.JSONDecodeError as exc:
                raise InputError(f"{source}: trust policy of {name} is not JSON: {exc}") from exc
        if not isinstance(document, dict) or "Statement" not in document:
            raise InputError(f"{source}: role {name} has no trust policy statements")
        self.checked += 1
        for index, statement in enumerate(_list(document["Statement"]), 1):
            if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
                continue
            actions = [str(a).lower() for a in _list(statement.get("Action"))]
            if not any(a in ASSUME_ACTIONS for a in actions):
                continue
            target = f"{name} statement {index}"
            conditions = self._conditions(statement.get("Condition") or {})
            if "NotPrincipal" in statement:
                self.add("high", "not-principal", source, target, "",
                         "Allow with NotPrincipal trusts everyone except the listed principals")
            principal = statement.get("Principal")
            if principal == "*" or (isinstance(principal, dict) and "*" in _list(principal.get("AWS"))):
                narrowed = [k for k in conditions if k in NARROWING_KEYS]
                if narrowed:
                    self.add("medium", "wildcard-principal", source, target, "*",
                             f"any AWS principal, narrowed only by {', '.join(sorted(narrowed))}")
                else:
                    self.add("critical", "wildcard-principal", source, target, "*",
                             'any AWS account can assume this role; the wfx campaign set '
                             '{"AWS": "*"} as persistence')
            if isinstance(principal, dict):
                for provider in _list(principal.get("Federated")):
                    self._audit_federated(source, target, str(provider), conditions)

    @staticmethod
    def _conditions(block: dict[str, Any]) -> dict[str, list[tuple[str, bool]]]:
        """Map lower-cased condition keys to (value, is_wildcard) from positive operators."""
        result: dict[str, list[tuple[str, bool]]] = {}
        if not isinstance(block, dict):
            return result
        for operator, pairs in block.items():
            base = operator.lower().split(":")[-1].removesuffix("ifexists")
            if base not in POSITIVE_OPS or not isinstance(pairs, dict):
                continue
            for key, values in pairs.items():
                result.setdefault(key.lower(), []).extend(
                    (str(v), base == "stringlike") for v in _list(values))
        return result

    def _audit_federated(self, source: str, target: str, provider: str,
                         conditions: dict[str, list[tuple[str, bool]]]) -> None:
        if ":saml-provider/" in provider or provider.startswith("cognito-identity"):
            return
        host = re.sub(r"^https?://", "", provider.split("oidc-provider/", 1)[-1]).rstrip("/").lower()
        platform = platform_of(provider)
        if platform == OTHER and host not in self.allow_issuers:
            self.add("medium", "unknown-issuer", source, target, host,
                     "OIDC provider is not GitHub or GitLab and not in --allow-issuer; check who runs it")
        subjects = conditions.get(f"{host}:sub", [])
        if not any(k == f"{host}:aud" for k in conditions):
            self.add("low", "no-aud", source, target, host,
                     "no audience condition; tokens minted for other services are accepted")
        if platform == GITLAB and f"{host}:project_id" in conditions:
            return
        if not subjects:
            if platform == GITLAB and f"{host}:namespace_id" in conditions:
                self.add("high", "sub-any-repo", source, target, host,
                         "only namespace_id is pinned, so any project in the group gets this role")
                return
            severity = "critical" if platform in (GITHUB, GITLAB) else "high"
            self.add(severity, "no-sub", source, target, host,
                     "no subject condition: any pipeline that can get a token from this issuer "
                     "can assume the role")
            return
        self.check_subjects(platform, subjects, source, target)

    # ---- Azure -----------------------------------------------------------
    def audit_credential(self, source: str, cred: dict[str, Any]) -> None:
        self.checked += 1
        name = str(cred.get("name", "?"))
        issuer = str(cred.get("issuer", ""))
        subject = str(cred.get("subject") or "")
        target = f"federated credential {name}"
        platform = platform_of(issuer)
        if WFX_NAME.match(name):
            self.add("critical", "wfx-credential", source, target, subject,
                     "name matches the wfx-ci-<n> credentials the wfx campaign added as persistence")
        norm = re.sub(r"^https?://", "", issuer).rstrip("/").lower()
        if platform == OTHER and norm not in self.allow_issuers and not norm.startswith(
                ("login.microsoftonline.com", "sts.windows.net")):
            self.add("medium", "unknown-issuer", source, target, issuer,
                     "issuer is not GitHub or GitLab and not in --allow-issuer; check who runs it")
        audiences = [str(a) for a in _list(cred.get("audiences"))]
        if audiences and audiences != [AZURE_AUDIENCE]:
            self.add("low", "aud-nonstandard", source, target, ", ".join(audiences),
                     f"audience is not the recommended {AZURE_AUDIENCE}")
        expression = cred.get("claimsMatchingExpression")
        if isinstance(expression, dict):
            expression = expression.get("value")
        if expression:
            text = str(expression)
            subs = re.findall(r"claims\[['\"]sub['\"]\]\s+matches\s+'([^']*)'", text)
            self.check_subjects(platform, [(s, True) for s in subs], source, target)
            if platform == GITHUB and not re.search(r"repository(_owner)?_id", text):
                self.add("medium", "flex-no-id", source, target, text,
                         "flexible credential does not pin repository_id or repository_owner_id")
        elif subject:
            self.check_subjects(platform, [(subject, False)], source, target)


def iter_records(source: str, data: Any) -> Iterator[tuple[str, str, Any]]:
    """Yield ('role', name, policy) or ('cred', name, credential) from an export."""
    if isinstance(data, dict):
        if "Statement" in data:
            yield "role", Path(source).stem, data
            return
        for key in ("RoleDetailList", "Roles", "value"):
            if isinstance(data.get(key), list):
                yield from iter_records(source, data[key])
                return
        if isinstance(data.get("Role"), dict):
            yield from iter_records(source, [data["Role"]])
            return
        raise InputError(f"{source}: not an IAM trust policy, role export or federated credential list")
    if not isinstance(data, list):
        raise InputError(f"{source}: unsupported JSON top level")
    for item in data:
        if isinstance(item, dict) and "AssumeRolePolicyDocument" in item:
            yield "role", str(item.get("RoleName") or item.get("Arn") or "?"), \
                item["AssumeRolePolicyDocument"]
        elif isinstance(item, dict) and "issuer" in item:
            yield "cred", str(item.get("name", "?")), item
        else:
            raise InputError(f"{source}: list entry is neither an IAM role nor a federated credential")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit AWS IAM trust policies and Azure federated credentials for CI OIDC "
                    "trust that is too broad or was planted.",
        epilog="Exports: aws iam get-account-authorization-details --filter Role, "
               "aws iam get-role, aws iam list-roles, a raw trust policy, or "
               "az ad app federated-credential list --id <app>.")
    parser.add_argument("paths", nargs="+", type=Path, help="JSON export files")
    parser.add_argument("--allow-repo", action="append", default=[], metavar="OWNER/REPO",
                        help="repository or GitLab project allowed to get cloud access (repeatable)")
    parser.add_argument("--allow-issuer", action="append", default=[], metavar="HOST",
                        help="extra OIDC issuer you run and trust (repeatable)")
    parser.add_argument("--ignore", action="append", default=[], metavar="RULE",
                        help="rule to leave out (repeatable)")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                        help="lowest severity that makes the exit code 1 (default: medium)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    auditor = Auditor(args.allow_repo, args.allow_issuer)
    try:
        for path in args.paths:
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise InputError(f"{path}: {exc}") from exc
            for kind, name, record in iter_records(str(path), data):
                if kind == "role":
                    auditor.audit_role(str(path), name, record)
                else:
                    auditor.audit_credential(str(path), record)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rank = SEVERITIES.index
    findings = sorted((f for f in auditor.findings if f.rule not in args.ignore),
                      key=lambda f: (-rank(f.severity), f.source, f.target, f.rule))
    failing = [f for f in findings if rank(f.severity) >= rank(args.fail_on)]
    if args.json:
        print(json.dumps({"checked": auditor.checked, "findings": [asdict(f) for f in findings]},
                         indent=2))
    else:
        for f in findings:
            print(f"{f.severity.upper():<8} {f.rule:<18} {f.target}  [{f.source}]")
            if f.subject:
                print(f"{'':9}{f.subject}")
            print(f"{'':9}{f.message}")
        print(f"{auditor.checked} trust document(s), {len(findings)} finding(s), "
              f"{len(failing)} at or above {args.fail_on}")
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
