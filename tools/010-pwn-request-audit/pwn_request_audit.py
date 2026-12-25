#!/usr/bin/env python3
"""Find GitHub Actions workflows that run fork pull request code with secrets.

A "pwn request" is a workflow that runs with the base repository's secrets
and write token (``workflow_run``, ``issue_comment``, ``pull_request_target``)
but checks out, downloads or otherwise runs code from a fork's pull request.
GitHub's December 2026 default block covers only ``pull_request_target`` in
public repositories; the ``workflow_run`` and ``issue_comment`` routes, and
private repositories, stay open. This tool reads workflow YAML as data and
reports where untrusted code or untrusted strings reach a privileged job.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

import yaml

SEVERITIES = ("info", "low", "medium", "high")
PRIVILEGED_TRIGGERS = ("workflow_run", "pull_request_target", "issue_comment")

# Expressions whose value the pull request author chooses.
UNTRUSTED_REF = re.compile(
    r"github\.event\.workflow_run\.(?:head_sha|head_branch|head_repository|head_commit\.id"
    r"|pull_requests)"
    r"|github\.event\.pull_request\.head\.(?:sha|ref|repo)"
    r"|github\.head_ref"
    r"|github\.event\.issue\.number|github\.event\.issue\.pull_request"
    r"|refs/pull/"
)
# Free-text fields the author controls; dangerous inside a shell script.
UNTRUSTED_TEXT = re.compile(
    r"github\.event\.workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.\w+))"
    r"|github\.event\.workflow_run\.head_repository\.(?:description|name|full_name)"
    r"|github\.event\.pull_request\.(?:title|body|head\.ref|head\.label)"
    r"|github\.event\.(?:comment|review|review_comment)\.body"
    r"|github\.event\.issue\.(?:title|body)"
    r"|github\.head_ref"
)
# Fields that can gate a job but are chosen by the author.
SPOOFABLE_GATE = re.compile(
    r"github\.event\.workflow_run\.(?:display_title|head_branch|head_commit\.message)"
    r"|github\.event\.pull_request\.(?:title|head\.ref)"
)
FORK_GUARD = re.compile(
    r"head_repository\.full_name\s*==\s*github\.repository"
    r"|github\.repository\s*==\s*github\.event\.workflow_run\.head_repository\.full_name"
    r"|head\.repo\.full_name\s*==\s*github\.repository"
    r"|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name"
    r"|head(?:_repository|\.repo)\.fork\s*==\s*false"
    r"|!\s*github\.event\.(?:workflow_run\.head_repository|pull_request\.head\.repo)\.fork"
    r"|author_association\s*==\s*'(?:OWNER|MEMBER|COLLABORATOR)'"
)
SHELL_PR_CHECKOUT = re.compile(
    r"\bgh\s+pr\s+checkout\b"
    r"|\bgit\s+(?:checkout|switch|reset)\b[^\n]*\$\{\{\s*github\.event\.(?:workflow_run\.head|pull_request\.head)"
)
SHELL_PR_FETCH = re.compile(r"\bgit\s+fetch\b[^\n]*\bpull/")
GIT_SWITCH = re.compile(r"\bgit\s+(?:checkout|switch|worktree\s+add|reset\s+--hard)\b")
OUTPUT_REF = re.compile(r"(needs\.([\w-]+)\.outputs|steps\.([\w-]+)\.outputs)\.[\w-]+")
SECRET_REF = re.compile(r"secrets\.([A-Za-z_][\w]*)|secrets\[")
DOWNLOAD_ACTIONS = ("actions/download-artifact", "dawidd6/action-download-artifact")
AGENT_OPEN_INPUTS = ("allowed_non_write_users",)


@dataclass
class Finding:
    severity: str
    rule: str
    path: str
    line: int
    job: str
    message: str


class LineLoader(yaml.SafeLoader):
    """SafeLoader that keeps the source line of every mapping as ``__line__``."""


def _construct_mapping(loader: LineLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    mapping = loader.construct_mapping(node, deep=True)
    mapping["__line__"] = node.start_mark.line + 1
    return mapping


LineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)
# Workflows use "on:", which YAML 1.1 reads as boolean true. Keep it a string.
LineLoader.yaml_implicit_resolvers = {
    k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:bool"]
    for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def text_of(value: Any) -> str:
    """Flatten a YAML value to text so expressions can be searched."""
    if isinstance(value, dict):
        return "\n".join(f"{k}: {text_of(v)}" for k, v in value.items() if k != "__line__")
    if isinstance(value, list):
        return "\n".join(text_of(v) for v in value)
    return "" if value is None else str(value)


def triggers(doc: dict[str, Any]) -> dict[str, Any]:
    on = doc.get("on", doc.get(True, {}))
    if isinstance(on, str):
        return {on: {}}
    if isinstance(on, list):
        return {str(t): {} for t in on}
    if isinstance(on, dict):
        return {str(k): (v or {}) for k, v in on.items() if k != "__line__"}
    return {}


def line_of(obj: Any, default: int = 0) -> int:
    return int(obj.get("__line__", default)) if isinstance(obj, dict) else default


def uses_of(step: dict[str, Any]) -> str:
    return str(step.get("uses", "")).strip()


def is_checkout(step: dict[str, Any]) -> bool:
    return uses_of(step).lower().startswith("actions/checkout@")


def is_download(step: dict[str, Any]) -> bool:
    u = uses_of(step).lower()
    if any(u.startswith(a + "@") for a in DOWNLOAD_ACTIONS):
        return True
    return bool(re.search(r"\bgh\s+run\s+download\b", str(step.get("run", ""))))


def job_downloads(job: dict[str, Any]) -> bool:
    return any(is_download(s) for s in job.get("steps", []) or [] if isinstance(s, dict))


def job_secrets(job: dict[str, Any]) -> list[str]:
    names = set(m.group(1) or "secrets[...]" for m in SECRET_REF.finditer(text_of(job)))
    if str(job.get("secrets", "")).strip() == "inherit":
        names.add("all (secrets: inherit)")
    if "tojson(secrets)" in text_of(job).replace(" ", "").lower():
        names.add("all (toJSON(secrets))")
    perms = job.get("permissions")
    if isinstance(perms, dict) and str(perms.get("id-token", "")) == "write":
        names.add("OIDC (id-token: write)")
    return sorted(names)


def guarded(job: dict[str, Any]) -> bool:
    cond = str(job.get("if", ""))
    if FORK_GUARD.search(cond):
        return True
    # e.g. contains(fromJSON('["OWNER", "MEMBER"]'), github.event.comment.author_association)
    return "author_association" in cond and bool(re.search(r"\b(?:OWNER|MEMBER|COLLABORATOR)\b", cond))


RUNS_ANYWAY = re.compile(r"\balways\(\)|!\s*cancelled\(\)|\bfailure\(\)")


def guarded_chain(name: str, jobs: dict[str, dict[str, Any]], seen: set[str] | None = None) -> bool:
    """True if this job, or a job it needs and only runs after, has a fork/author guard."""
    seen = seen or set()
    job = jobs.get(name)
    if job is None or name in seen:
        return False
    seen.add(name)
    if guarded(job):
        return True
    if RUNS_ANYWAY.search(str(job.get("if", ""))):
        return False
    return any(guarded_chain(dep, jobs, seen) for dep in _needs(job))


def tainted_ref(value: str, jobs: dict[str, str], steps: dict[str, str]) -> str | None:
    """Return why a checkout ref/repository value is untrusted, or None."""
    if UNTRUSTED_REF.search(value):
        return "the pull request's head commit"
    for m in OUTPUT_REF.finditer(value):
        if m.group(2) in jobs:
            return f"a ref from job '{m.group(2)}' (taken from {jobs[m.group(2)]})"
        if m.group(3) in steps:
            return f"a ref from step '{m.group(3)}' (taken from {steps[m.group(3)]})"
    return None


def tainted_jobs(jobs: dict[str, dict[str, Any]]) -> dict[str, str]:
    """Jobs whose outputs carry a fork-controlled value, followed across needs."""
    taint: dict[str, str] = {}
    changed = True
    while changed:
        changed = False
        for name, job in jobs.items():
            if name in taint or not job.get("outputs"):
                continue
            text = text_of(job)
            why = None
            if job_downloads(job):
                why = "a downloaded artifact"
            elif UNTRUSTED_REF.search(text):
                why = "the pull request head"
            else:
                for dep in _needs(job):
                    if dep in taint and f"needs.{dep}.outputs" in text:
                        why = taint[dep]
                        break
            if why:
                taint[name] = why
                changed = True
    return taint


def approval_gate(name: str, jobs: dict[str, dict[str, Any]], seen: set[str] | None = None) -> str | None:
    """Name of an environment on this job or any job it needs (a possible review gate)."""
    seen = seen or set()
    job = jobs.get(name)
    if job is None or name in seen:
        return None
    seen.add(name)
    env = job.get("environment")
    if env:
        return str(env.get("name", "?")) if isinstance(env, dict) else str(env)
    for dep in _needs(job):
        found = approval_gate(dep, jobs, seen)
        if found:
            return found
    return None


class Auditor:
    def __init__(self) -> None:
        self.findings: list[Finding] = []

    def add(self, sev: str, rule: str, path: Path, line: int, job: str, msg: str) -> None:
        self.findings.append(Finding(sev, rule, str(path), line, job, msg))

    def audit_file(self, path: Path) -> None:
        try:
            doc = yaml.load(path.read_text(encoding="utf-8"), Loader=LineLoader)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            self.add("low", "parse-error", path, 0, "", f"cannot read workflow: {exc}".splitlines()[0])
            return
        if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
            return
        trig = triggers(doc)
        privileged = [t for t in PRIVILEGED_TRIGGERS if t in trig]
        jobs = {k: v for k, v in doc["jobs"].items() if k != "__line__" and isinstance(v, dict)}
        for name, job in jobs.items():
            if "tojson(secrets)" in text_of(job).replace(" ", "").lower():
                self.add("high", "secrets-dump", path, line_of(job), name,
                         "toJSON(secrets) exposes every secret to one step, as in the "
                         "December 2026 safe-rlhf secret theft")

        for name, job in jobs.items():
            self._agent_inputs(path, name, job, bool(privileged))
        if not privileged:
            return

        trig_label = "/".join(privileged)
        taint = tainted_jobs(jobs)
        for name, job in jobs.items():
            self._audit_job(path, name, job, trig_label, taint, approval_gate(name, jobs),
                            guarded_chain(name, jobs))

    def _agent_inputs(self, path: Path, name: str, job: dict[str, Any], privileged: bool) -> None:
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict) or not isinstance(step.get("with"), dict):
                continue
            for key in AGENT_OPEN_INPUTS:
                if str(step["with"].get(key, "")).strip() == "*":
                    self.add("high" if privileged else "medium", "agent-open-to-all", path,
                             line_of(step), name,
                             f"{uses_of(step) or 'step'} sets {key}: '*', so any GitHub user can drive "
                             "the agent with this job's secrets")

    def _audit_job(self, path: Path, name: str, job: dict[str, Any], trig: str,
                   taint: dict[str, str], gate: str | None, is_guarded: bool) -> None:
        steps = [s for s in job.get("steps", []) or [] if isinstance(s, dict)]
        secrets = job_secrets(job)
        self_hosted = "self-hosted" in text_of(job.get("runs-on", "")).lower()
        cond = str(job.get("if", ""))

        if SPOOFABLE_GATE.search(cond) and not is_guarded:
            short = " ".join(cond.split())
            short = short if len(short) <= 100 else short[:97] + "..."
            self.add("medium", "spoofable-gate", path, line_of(job), name,
                     f"job condition '{short}' uses a field the PR author chooses")

        if str(job.get("uses", "")).startswith("./") and str(job.get("secrets", "")) == "inherit":
            self.add("medium", "inherit-in-privileged", path, line_of(job), name,
                     f"reusable workflow gets every secret (secrets: inherit) on {trig}")

        step_taint: dict[str, str] = {}
        for idx, step in enumerate(steps):
            uses = uses_of(step)
            run = str(step.get("run", ""))
            with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
            sline = line_of(step)

            if step.get("id") and (is_download(step) or UNTRUSTED_REF.search(text_of(step))):
                step_taint[str(step["id"])] = ("a downloaded artifact" if is_download(step)
                                               else "the pull request head")
            if is_download(step):
                if uses and "path" not in with_:
                    rest = steps[idx + 1:]
                    if any("run" in s or uses_of(s).startswith("./") for s in rest):
                        self.add("medium", "artifact-in-workspace", path, sline, name,
                                 "artifact from the triggering run is unpacked into the workspace "
                                 "before code runs; it can overwrite scripts or config")

            if is_checkout(step):
                if str(with_.get("allow-unsafe-pr-checkout", "")).lower() == "true":
                    self.add("high", "unsafe-checkout-optout", path, sline, name,
                             f"allow-unsafe-pr-checkout: true turns off checkout's fork protection on {trig}")
                why = None
                for key in ("ref", "repository"):
                    why = why or tainted_ref(str(with_.get(key, "")), taint, step_taint)
                if why:
                    executes = [s for s in steps[idx + 1:]
                                if "run" in s or uses_of(s).startswith("./")]
                    sev = "low" if (is_guarded or gate) else ("high" if executes else "medium")
                    detail = f"{trig} job checks out {why}"
                    if executes:
                        detail += f", then runs {len(executes)} step(s) after it"
                    if secrets:
                        detail += f"; secrets reachable: {', '.join(secrets)}"
                    if is_guarded:
                        detail += "; job has a same-repository or author guard"
                    elif gate:
                        detail += (f"; gated by environment '{gate}', safe only if it requires "
                                   "reviewers who read the fork diff")
                    rule = "artifact-derived-checkout" if "artifact" in why else "untrusted-checkout"
                    self.add(sev, rule, path, sline, name, detail)
                    if self_hosted and not (is_guarded or gate):
                        self.add("high", "self-hosted-untrusted", path, line_of(job), name,
                                 "fork code runs on a self-hosted runner, which can keep state between jobs")

            if run:
                m = SHELL_PR_CHECKOUT.search(run)
                fetch = SHELL_PR_FETCH.search(run)
                if m or (fetch and GIT_SWITCH.search(run)):
                    what = (m or fetch).group(0).strip()  # type: ignore[union-attr]
                    self.add("low" if (is_guarded or gate) else "high", "shell-pr-checkout", path,
                             sline, name, f"script checks out pull request code ('{what}') on {trig}, "
                             "outside checkout's fork protection")
                elif fetch:
                    self.add("low" if (is_guarded or gate) else "medium", "shell-pr-fetch", path,
                             sline, name, f"script fetches pull request code ('{fetch.group(0).strip()}') "
                             f"on {trig}; fine as data, but nothing may run from it")
                for expr in re.findall(r"\$\{\{(.*?)\}\}", run, re.S):
                    if UNTRUSTED_TEXT.search(expr):
                        self.add("high", "expression-injection", path, sline, name,
                                 f"'${{{{{expr.strip()}}}}}' is pasted into a shell script; the PR "
                                 "author controls it. Pass it through env instead")


def _needs(job: dict[str, Any]) -> list[str]:
    needs = job.get("needs", [])
    if isinstance(needs, str):
        return [needs]
    return [str(n) for n in needs] if isinstance(needs, list) else []


def find_workflows(paths: Iterable[str]) -> list[Path]:
    out: list[Path] = []
    for p in map(Path, paths):
        if p.is_file():
            out.append(p)
        elif p.is_dir():
            wf = p / ".github" / "workflows"
            base = wf if wf.is_dir() else p
            out.extend(sorted(x for x in base.rglob("*") if x.suffix in (".yml", ".yaml") and x.is_file()))
        else:
            raise FileNotFoundError(str(p))
    return out


def render_text(findings: list[Finding], scanned: int) -> str:
    lines = [f"Scanned {scanned} workflow file(s)."]
    for f in findings:
        loc = f"{f.path}:{f.line}" if f.line else f.path
        job = f" [job {f.job}]" if f.job else ""
        lines.append(f"{f.severity.upper():<6} {f.rule:<26} {loc}{job}")
        lines.append(f"       {f.message}")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}
    lines.append("Summary: " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Find GitHub Actions workflows that run fork PR code with secrets "
                    "(workflow_run, issue_comment, pull_request_target).")
    ap.add_argument("paths", nargs="*", default=["."],
                    help="repository roots, workflow folders or files (default: .)")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                    help="exit 1 if a finding is at or above this severity (default: medium)")
    ap.add_argument("--ignore", action="append", default=[], metavar="RULE",
                    help="skip a rule (repeatable)")
    args = ap.parse_args(argv)

    try:
        files = find_workflows(args.paths)
    except FileNotFoundError as exc:
        print(f"error: path not found: {exc}", file=sys.stderr)
        return 2
    auditor = Auditor()
    for f in files:
        auditor.audit_file(f)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings = sorted((f for f in auditor.findings if f.rule not in args.ignore),
                      key=lambda f: (-order[f.severity], f.path, f.line, f.rule))
    if args.json:
        print(json.dumps({"scanned": len(files), "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(render_text(findings, len(files)))
    threshold = order[args.fail_on]
    return 1 if any(order[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
