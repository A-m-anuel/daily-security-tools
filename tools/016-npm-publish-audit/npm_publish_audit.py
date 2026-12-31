#!/usr/bin/env python3
"""Audit CI pipelines that publish to npm before token-based direct publishing ends.

npm is removing direct ``npm publish`` from granular access tokens that bypass
two-factor authentication (GitHub targeted January 2027; later reports give
28 February 2027). What is left for automation is trusted publishing (OIDC),
or a stage-only token with ``npm stage publish`` and a maintainer approving
with 2FA. Trusted publishing has its own conditions that pipelines often miss:
GitHub-hosted, GitLab.com or CircleCI cloud runners only, ``id-token: write``
or an ``id_tokens`` entry with the npm audience, npm CLI 11.5.1+, Node 22.14.0+,
and a ``repository.url`` that matches the repository exactly.

This tool reads workflow files, ``.npmrc`` and ``package.json`` and reports
which publish jobs will break, which are not ready for OIDC, and which tokens
are shared or committed. It never runs npm and never uses the network.
"""
from __future__ import annotations

import argparse
import configparser
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator

import yaml

SEVERITIES = ("info", "low", "medium", "high")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
NPM_AUDIENCE = "npm:registry.npmjs.org"
MIN_NODE = (22, 14, 0)
MIN_NPM = (11, 5, 1)
TOKEN_VARS = ("NODE_AUTH_TOKEN", "NPM_TOKEN", "NPM_AUTH_TOKEN", "NPM_PUBLISH_TOKEN")
TOKEN_VAR_RE = re.compile(r"\b(?:%s)\b" % "|".join(TOKEN_VARS))
SECRET_RE = re.compile(r"secrets\.([A-Za-z0-9_]+)")
STAGE_RE = re.compile(r"\bnpm\s+stage\s+publish\b")
PUBLISH_RE = re.compile(
    r"\b(?:npm|pnpm)\s+(?:-{1,2}[\w-]+(?:=\S+)?\s+)*publish\b"
    r"|\byarn\s+npm\s+publish\b"
    r"|\bchangeset\s+publish\b|\blerna\s+publish\b|\bsemantic-release\b"
)
INSTALL_RE = re.compile(r"\b(?:npm\s+(?:ci|install|i)|pnpm\s+(?:install|i)|yarn\s+install)\b|^\s*yarn\s*$", re.M)
NPM_UPGRADE_RE = re.compile(r"\bnpm\s+(?:i|install)\s+(?:-g|--global)\s+npm@([\w.^~<>=-]+)")
PROVENANCE_OFF_RE = re.compile(r"--provenance(?:=|\s+)false|NPM_CONFIG_PROVENANCE\W+false", re.I)
NPMRC_TOKEN_RE = re.compile(r"_(?:authToken|auth|password)\s*=\s*(.+)$")
PUBLISH_ACTIONS = ("js-devtools/npm-publish",)


def is_install(text: str) -> bool:
    """True if the commands install dependencies (upgrading npm itself does not count)."""
    return bool(INSTALL_RE.search(NPM_UPGRADE_RE.sub("", text)))


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    message: str


def version_tuple(text: str) -> tuple[int, ...] | None:
    m = re.match(r"^\s*v?(\d+)(?:\.(\d+|x))?(?:\.(\d+|x))?", str(text))
    if not m:
        return None
    return tuple(int(p) if p and p.isdigit() else 0 for p in m.groups())


def fmt_version(v: tuple[int, ...]) -> str:
    parts = list(v)
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return ".".join(map(str, parts))


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def flatten_text(value: Any) -> str:
    """Join every string inside a YAML value, for regex checks over a whole job."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return "\n".join(f"{k}: {flatten_text(v)}" for k, v in value.items())
    if isinstance(value, list):
        return "\n".join(flatten_text(v) for v in value)
    return "" if value is None else str(value)


def token_secrets(env: Any) -> set[str]:
    """Secret names that feed an npm token variable in a GitHub env block."""
    out: set[str] = set()
    if isinstance(env, dict):
        for key, val in env.items():
            if str(key) in TOKEN_VARS:
                names = SECRET_RE.findall(str(val))
                out.update(names or [f"<{key}>"])
    return out


def mask(value: str) -> str:
    value = value.strip().strip("'\"")
    return value[:4] + "…" if len(value) > 8 else "…"


def normalize_repo(url: str) -> str | None:
    url = url.strip()
    if not url:
        return None
    url = re.sub(r"^(?:git\+|github:)", "", url)
    url = re.sub(r"^git@([^:]+):", r"https://\1/", url)
    url = re.sub(r"^(?:ssh|git)://(?:git@)?", "https://", url)
    if re.fullmatch(r"[\w.-]+/[\w.-]+", url):
        url = "https://github.com/" + url
    url = re.sub(r"\.git$", "", url.rstrip("/"))
    return url


class Auditor:
    def __init__(self, repo: str | None = None) -> None:
        self.findings: list[Finding] = []
        self.publish_jobs = 0
        self.expected_repo = normalize_repo(repo) if repo else None

    def add(self, rule: str, severity: str, path: str, message: str) -> None:
        self.findings.append(Finding(rule, severity, path, message))

    # ---------- discovery ----------
    def scan(self, root: Path) -> None:
        root = root.resolve()
        if root.is_file():
            self.scan_file(root, root.parent)
            return
        if self.expected_repo is None:
            self.expected_repo = git_origin(root)
        for path in walk(root):
            self.scan_file(path, root)

    def scan_file(self, path: Path, root: Path) -> None:
        rel = path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)
        name = path.name
        if name == ".npmrc":
            self.check_npmrc(path, rel)
        elif name == "package.json":
            self.check_package(path, rel)
        elif path.suffix in (".yml", ".yaml"):
            parts = path.parts
            if ".github" in parts and "workflows" in parts:
                self.check_github(path, rel)
            elif name.endswith("gitlab-ci.yml") or name.endswith("gitlab-ci.yaml"):
                self.check_gitlab(path, rel)
            elif ".circleci" in parts and name.startswith("config"):
                self.check_circleci(path, rel)

    # ---------- .npmrc and package.json ----------
    def check_npmrc(self, path: Path, rel: str) -> None:
        for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            m = NPMRC_TOKEN_RE.search(line.split("#", 1)[0].strip())
            if m and "${" not in m.group(1) and m.group(1).strip():
                self.add("npmrc-literal-token", "high", f"{rel}:{n}",
                         f"a literal npm credential ({mask(m.group(1))}) is committed; revoke it and read it from "
                         "${NPM_TOKEN} instead, or drop it if trusted publishing replaces it")
            if PROVENANCE_OFF_RE.search(line) or re.match(r"\s*provenance\s*=\s*false", line):
                self.add("provenance-disabled", "info", f"{rel}:{n}", "provenance is turned off in .npmrc")

    def check_package(self, path: Path, rel: str) -> None:
        try:
            data = json.loads(path.read_text(errors="replace"))
        except json.JSONDecodeError as exc:
            self.add("unreadable", "low", rel, f"package.json is not valid JSON: {exc.msg}")
            return
        if not isinstance(data, dict) or data.get("private") is True or "name" not in data:
            return
        if str(data.get("publishConfig", {}).get("provenance", "")).lower() == "false":
            self.add("provenance-disabled", "info", rel, f"{data['name']}: publishConfig.provenance is false")
        repo = data.get("repository")
        url = repo.get("url") if isinstance(repo, dict) else repo
        if not url:
            self.add("repo-url-missing", "medium", rel,
                     f"{data['name']} has no repository.url; trusted publishing needs it to match the CI repository")
            return
        got = normalize_repo(str(url))
        if self.expected_repo and got != self.expected_repo:
            self.add("repo-url-mismatch", "medium", rel,
                     f"{data['name']}: repository.url {url!r} does not match {self.expected_repo}; "
                     "trusted publishing compares them exactly (case-sensitive)")

    # ---------- GitHub Actions ----------
    def check_github(self, path: Path, rel: str) -> None:
        doc = load_yaml(path)
        if not isinstance(doc, dict):
            return
        wf_perm = has_id_token(doc.get("permissions"))
        wf_env = token_secrets(doc.get("env"))
        for job_id, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            where = f"{rel}:{job_id}"
            uses = str(job.get("uses", ""))
            if uses.startswith("./.github/workflows/"):
                target = workflow_root(path) / Path(uses).name
                if target.is_file() and workflow_publishes(target):
                    if not (has_id_token(job.get("permissions")) or (wf_perm and "permissions" not in job)):
                        self.add("reusable-caller-no-id-token", "medium", where,
                                 f"calls {uses}, which publishes to npm, without id-token: write; with trusted "
                                 "publishing both the caller and the called workflow need it")
                continue
            job_perm = has_id_token(job["permissions"]) if "permissions" in job else wf_perm
            job_env = wf_env | token_secrets(job.get("env"))
            publish_secrets: set[str] = set()
            install_secrets: set[str] = set()
            publishes = staged = False
            node: tuple[int, ...] | None = None
            npm_pin: str | None = None
            commands: list[str] = []
            for step in job.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                env = job_env | token_secrets(step.get("env"))
                run = str(step.get("run", ""))
                step_uses = str(step.get("uses", "")).lower()
                with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
                commands.append(run)
                if step_uses.startswith("actions/setup-node") and "node-version" in with_:
                    node = version_tuple(str(with_["node-version"])) or node
                m = NPM_UPGRADE_RE.search(run)
                if m:
                    npm_pin = m.group(1)
                inline = set(SECRET_RE.findall(run)) if TOKEN_VAR_RE.search(run) or "_authToken" in run else set()
                if any(step_uses.startswith(a) for a in PUBLISH_ACTIONS):
                    publishes = True
                    publish_secrets |= env | set(SECRET_RE.findall(str(with_.get("token", ""))))
                elif STAGE_RE.search(run):
                    staged = True
                elif PUBLISH_RE.search(run):
                    publishes = True
                    publish_secrets |= env | inline
                elif is_install(run):
                    install_secrets |= env | inline
            if not (publishes or staged):
                continue
            self.publish_jobs += 1
            runner = job.get("runs-on")
            self.check_common(where, "github", publishes, publish_secrets, install_secrets,
                              has_oidc=job_perm, node=node, npm_pin=npm_pin, commands=commands)
            self.check_github_runner(where, runner)

    def check_github_runner(self, where: str, runner: Any) -> None:
        if isinstance(runner, dict):
            labels = [str(x) for x in as_list(runner.get("labels"))]
            if "group" in runner and not labels:
                self.add("runner-unverified", "low", where,
                         f"runs on runner group {runner['group']!r}; trusted publishing works only on GitHub-hosted runners")
                return
        else:
            labels = [str(x) for x in as_list(runner)]
        if any(lab.lower() == "self-hosted" for lab in labels):
            self.add("self-hosted-runner", "high", where,
                     "publishes from a self-hosted runner; npm trusted publishing does not support self-hosted "
                     "runners yet, so this job has no OIDC path when token publishing ends")
        elif labels and not all(re.match(r"(ubuntu|windows|macos)-", lab) or "${{" in lab for lab in labels):
            self.add("runner-unverified", "low", where,
                     f"runner labels {labels} are not standard GitHub-hosted images; confirm they are GitHub-hosted")

    # ---------- GitLab CI ----------
    def check_gitlab(self, path: Path, rel: str) -> None:
        doc = load_yaml(path)
        if not isinstance(doc, dict):
            return
        default = doc.get("default") if isinstance(doc.get("default"), dict) else {}
        top_vars = doc.get("variables") if isinstance(doc.get("variables"), dict) else {}
        default_image = default.get("image", doc.get("image"))
        for job_id, job in doc.items():
            if not isinstance(job, dict) or str(job_id).startswith(".") or job_id in ("default", "variables", "workflow", "include", "stages"):
                continue
            if not any(k in job for k in ("script", "before_script", "after_script")):
                continue
            commands = [str(c) for key in ("before_script", "script", "after_script") for c in as_list(job.get(key))]
            text = "\n".join(commands)
            publishes = bool(PUBLISH_RE.search(text))
            staged = bool(STAGE_RE.search(text))
            if not (publishes or staged):
                continue
            self.publish_jobs += 1
            where = f"{rel}:{job_id}"
            variables = {**top_vars, **(job.get("variables") or {})}
            tokens = {f"${v}" for v in TOKEN_VARS if v in variables or re.search(r"\$\{?%s\b" % v, text)}
            install = tokens if is_install(text) else set()
            id_tokens = job.get("id_tokens", default.get("id_tokens")) or {}
            auds = {str(a) for spec in (id_tokens.values() if isinstance(id_tokens, dict) else [])
                    if isinstance(spec, dict) for a in as_list(spec.get("aud"))}
            if id_tokens and NPM_AUDIENCE not in auds:
                self.add("wrong-oidc-audience", "high", where,
                         f"id_tokens audiences {sorted(auds)} do not include {NPM_AUDIENCE!r}; npm rejects the token")
            image = job.get("image", default_image)
            image = image.get("name") if isinstance(image, dict) else image
            node = None
            m = re.match(r"(?:.*/)?node:(\d+(?:\.\d+){0,2})", str(image or ""))
            if m:
                node = version_tuple(m.group(1))
            npm_pin = next((g.group(1) for g in map(NPM_UPGRADE_RE.search, commands) if g), None)
            self.check_common(where, "gitlab", publishes, tokens, install, has_oidc=bool(id_tokens),
                              node=node, npm_pin=npm_pin, commands=commands)
            tags = [str(t) for t in as_list(job.get("tags", default.get("tags")))]
            if tags and not all(t.startswith("saas-") for t in tags):
                self.add("runner-unverified", "low", where,
                         f"job uses runner tags {tags}; trusted publishing works only on GitLab.com shared runners")

    # ---------- CircleCI ----------
    def check_circleci(self, path: Path, rel: str) -> None:
        doc = load_yaml(path)
        if not isinstance(doc, dict):
            return
        for job_id, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            commands = []
            for step in as_list(job.get("steps")):
                if isinstance(step, dict) and "run" in step:
                    run = step["run"]
                    commands.append(str(run.get("command", "")) if isinstance(run, dict) else str(run))
            text = "\n".join(commands)
            publishes = bool(PUBLISH_RE.search(text))
            if not (publishes or STAGE_RE.search(text)):
                continue
            self.publish_jobs += 1
            where = f"{rel}:{job_id}"
            tokens = {f"${v}" for v in TOKEN_VARS if re.search(r"\$\{?%s\b" % v, text)}
            oidc = "circleci run oidc get" in text and NPM_AUDIENCE in text
            install = tokens if is_install(text) else set()
            self.check_common(where, "circleci", publishes, tokens, install, has_oidc=oidc,
                              node=None, npm_pin=next((g.group(1) for g in map(NPM_UPGRADE_RE.search, commands) if g), None),
                              commands=commands)
            if "/" in str(job.get("resource_class", "")):
                self.add("self-hosted-runner", "high", where,
                         "uses a namespaced resource_class (self-hosted runner); trusted publishing needs CircleCI cloud")

    # ---------- shared checks for a publishing job ----------
    def check_common(self, where: str, ci: str, publishes: bool, publish_tokens: set[str],
                     install_tokens: set[str], *, has_oidc: bool, node: tuple[int, ...] | None,
                     npm_pin: str | None, commands: list[str]) -> None:
        if publishes and publish_tokens:
            self.add("token-direct-publish", "high", where,
                     f"publishes directly with an npm token ({', '.join(sorted(publish_tokens))}); npm is ending direct "
                     "publish for bypass-2FA tokens, so move to trusted publishing, or a stage-only token with "
                     "`npm stage publish`")
        if not has_oidc and publishes:
            hint = {"github": "add `permissions: id-token: write`",
                    "gitlab": f"add `id_tokens: NPM_ID_TOKEN: aud: \"{NPM_AUDIENCE}\"`",
                    "circleci": f"get NPM_ID_TOKEN with `circleci run oidc get --claims '{{\"aud\": \"{NPM_AUDIENCE}\"}}'`"}[ci]
            self.add("missing-oidc", "medium" if publish_tokens else "high", where,
                     f"publish job cannot use trusted publishing yet; {hint}")
        shared = publish_tokens & install_tokens
        if shared:
            self.add("shared-token", "medium", where,
                     f"the same token ({', '.join(sorted(shared))}) installs and publishes; use a separate read-only "
                     "token for installs, since trusted publishing does not cover npm install")
        if node and node < MIN_NODE:
            self.add("node-too-old", "medium", where,
                     f"Node {fmt_version(node)} is older than 22.14.0, the minimum for trusted publishing")
        pin = version_tuple(npm_pin) if npm_pin and npm_pin not in ("latest", "next") else None
        if pin and pin < MIN_NPM:
            self.add("npm-too-old", "medium", where,
                     f"installs npm@{npm_pin}; trusted publishing needs npm 11.5.1 or later")
        elif not npm_pin and node and node[0] < 24:
            self.add("npm-maybe-old", "low", where,
                     f"Node {node[0]} bundles npm older than 11.5.1 and the job does not upgrade npm; "
                     "add `npm install -g npm@latest` or use Node 24")
        if any(PROVENANCE_OFF_RE.search(c) for c in commands):
            self.add("provenance-disabled", "info", where, "publishes with provenance turned off")


def has_id_token(perms: Any) -> bool:
    if perms == "write-all":
        return True
    return isinstance(perms, dict) and str(perms.get("id-token", "")).lower() == "write"


def workflow_root(path: Path) -> Path:
    return path.parent


def workflow_publishes(path: Path) -> bool:
    doc = load_yaml(path)
    text = flatten_text(doc.get("jobs") if isinstance(doc, dict) else "")
    return bool(PUBLISH_RE.search(text) or STAGE_RE.search(text))


def load_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(errors="replace"))
    except yaml.YAMLError:
        return None


def git_origin(root: Path) -> str | None:
    cfg = root / ".git" / "config"
    if not cfg.is_file():
        return None
    parser = configparser.ConfigParser(strict=False)
    try:
        parser.read(cfg)
        return normalize_repo(parser.get('remote "origin"', "url"))
    except (configparser.Error, KeyError):
        return None


def walk(root: Path) -> Iterator[Path]:
    for path in sorted(root.iterdir()):
        if path.is_dir() and not path.is_symlink():
            if path.name not in SKIP_DIRS:
                yield from walk(path)
        elif path.is_file():
            yield path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="npm_publish_audit.py",
        description="Find npm publish jobs that break when bypass-2FA tokens lose direct publish, "
                    "and check readiness for trusted publishing (OIDC). Reads files only.")
    p.add_argument("paths", nargs="*", default=["."], help="repositories or files to scan (default: .)")
    p.add_argument("--repo", help="expected repository URL or owner/name for repository.url "
                                  "(default: origin from .git/config)")
    p.add_argument("--fail-on", choices=SEVERITIES, default="medium",
                   help="exit 1 if a finding at or above this severity exists (default: medium)")
    p.add_argument("--json", action="store_true", help="print JSON")
    return p


def run(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    auditor = Auditor(args.repo)
    for raw in args.paths:
        path = Path(raw)
        if not path.exists():
            print(f"error: {raw} does not exist", file=sys.stderr)
            return 2
        auditor.scan(path)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings = sorted(auditor.findings, key=lambda f: (-order[f.severity], f.rule, f.path))
    counts = {s: sum(f.severity == s for f in findings) for s in reversed(SEVERITIES)}
    if args.json:
        print(json.dumps({"publish_jobs": auditor.publish_jobs, "counts": counts,
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule}: {f.path}\n    {f.message}")
        print(f"{auditor.publish_jobs} publish job(s) checked; " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    threshold = order[args.fail_on]
    return 1 if any(order[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(run())
