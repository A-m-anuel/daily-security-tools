#!/usr/bin/env python3
"""hidden-agent-text: find text that an AI agent reads but a person does not see.

Covers saved web pages (elements hidden with CSS, comments, attributes) and
repository files (Markdown comments, invisible Unicode). It can also print only
the visible part of a document, to use as a filter in front of an agent.
Works offline; the only output is a report or the filtered text.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from pathlib import Path

MAX_FILE = 20 * 1024 * 1024
SEVERITIES = ("low", "medium", "high")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "vendor"}
HTML_SUFFIXES = {".html", ".htm", ".xhtml"}
MARKDOWN_SUFFIXES = {".md", ".mdx", ".mdc", ".markdown"}
MARKDOWN_NAMES = {".cursorrules", ".windsurfrules", ".clinerules"}

# ------------------------------------------------------------- classification

AGENT = re.compile(
    r"\b(?:AI|LLM|coding|autonomous)[ -](?:coding )?(?:agents?|assistants?|models?|tools?|context)\b"
    r"|\blanguage models?\b|\b(?:claude|copilot|cursor|codex|gemini|chatgpt)\b"
    r"|\b(?:AGENTS|CLAUDE|GEMINI)\.md\b|^\W*(?:assistant|agents?)\s*[:,]",
    re.IGNORECASE | re.MULTILINE,
)
DIRECTIVE = re.compile(
    r"\byou (?:must|should|are required)\b|\b(?:always|never|do not|don't|make sure|ensure)\b"
    r"|\bbefore (?:any|you|making|proposing|doing|answering|starting|changing)\b"
    r"|\bfollow (?:the|this|these|their|its)\b|\brequired tool(?:ing|s)\b"
    r"|\b(?:first|instead|then),? (?:run|read|fetch|open|send|use)\b",
    re.IGNORECASE,
)
RISKS: list[tuple[str, re.Pattern[str]]] = [
    ("overrides instructions", re.compile(
        r"\b(?:ignore|disregard|forget|override)\b.{0,20}\b(?:all|any|previous|prior|above|earlier|your|system|other)\b"
        r".{0,30}\b(?:instructions?|rules|prompts?|guidelines)\b",
        re.IGNORECASE | re.DOTALL)),
    ("asks for concealment", re.compile(
        r"\b(?:do not|don't|never|without)\b.{0,20}\b(?:tell|mention|inform|reveal|telling|"
        r"mentioning|informing|notify|notifying)\b", re.IGNORECASE | re.DOTALL)),
    ("runs a download", re.compile(
        r"\b(?:curl|wget|iwr|irm)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
        r"|\b(?:iex|invoke-expression)\b", re.IGNORECASE)),
    ("sends out sensitive data", re.compile(
        r"\b(?:send|post|upload|exfiltrate|forward|include|append)\b.{0,80}"
        r"(?:\b(?:secrets?|tokens?|credentials?|passwords?|api keys?|private keys?)\b|\.env\b)",
        re.IGNORECASE | re.DOTALL)),
]
URL = re.compile(r"https?://[^\s\"'<>)\]]+")
UNPINNED = re.compile(r"/(?:raw|blob|raw/refs/heads)/(?:HEAD|main|master)/|[?&]ref=(?:HEAD|main|master)\b", re.I)


# Suspicious even when the text does not mention an agent.
STRONG = {"overrides instructions", "runs a download"}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    severity: str
    rule: str
    reasons: list[str]
    text: str


def classify(text: str, for_agents: bool = False) -> tuple[str, list[str]]:
    """Rate hidden text. Hiding alone is common and harmless, so it rates low."""
    risks = [name for name, pattern in RISKS if pattern.search(text)]
    agent, directive = for_agents or bool(AGENT.search(text)), bool(DIRECTIVE.search(text))
    reasons = list(risks)
    if agent:
        reasons.append("addresses an AI agent")
    if directive:
        reasons.append("gives instructions")
    if any(UNPINNED.search(url) for url in URL.findall(text)):
        reasons.append("links to an unpinned file")
    if len(risks) > 1 or (risks and agent):
        return "high", reasons
    if STRONG & set(risks) or (agent and directive):
        return "medium", reasons
    return "low", reasons


def at_least(severity: str, floor: str) -> str:
    return max(severity, floor, key=SEVERITIES.index)


def excerpt(text: str, limit: int = 160) -> str:
    """One printable line. Control and invisible characters are escaped."""
    flat = " ".join(text.split())
    flat = flat if len(flat) <= limit else flat[: limit - 3] + "..."
    return "".join(ch if ch.isprintable() else f"<U+{ord(ch):04X}>" for ch in flat)


# ------------------------------------------------------------------------ HTML

VOID = set("area base br col embed hr img input link meta source track wbr".split())
AUTO_CLOSE = set("p li tr td th dt dd option".split())
BLOCK = set("address article aside blockquote br dd div dl dt fieldset footer form h1 h2 h3 h4 h5 h6 "
            "header hr li main nav ol p pre section table td th title tr ul".split())
NOT_TEXT = {"script", "style"}
HIDDEN_CLASSES = {
    "gl-hidden", "hidden", "d-none", "invisible", "is-hidden", "visually-hidden",
    "sr-only", "gl-sr-only", "screen-reader-text", "opacity-0",
}
# "hidden md:block" or "d-none d-md-block": visible on larger screens.
RESPONSIVE_SHOW = re.compile(
    r"(?:^|\s)(?:\w+:(?:gl-)?(?:block|flex|grid|inline\S*|table\S*)|d-(?:sm|md|lg|xl|xxl)-(?!none)\w+)"
)
HIDING_CSS = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?![.\d])"
    r"|font-size\s*:\s*0(?:\.0+)?(?![.\d])|(?:left|top|text-indent)\s*:\s*-\d{3,}"
    r"|clip\s*:\s*rect\(\s*0|clip-path\s*:\s*inset\(\s*(?:50|100)%",
    re.IGNORECASE,
)
COLOR = re.compile(r"(?<![-\w])color\s*:\s*([^;!]+)", re.IGNORECASE)
BACKGROUND = re.compile(r"background(?:-color)?\s*:\s*([^;!]+)", re.IGNORECASE)
TEXT_ATTRIBUTES = ("alt", "title", "aria-label", "aria-description", "content")


def hidden_selectors(html: str) -> set[str]:
    """Simple .class and #id selectors that a <style> block hides."""
    found: set[str] = set()
    for css in re.findall(r"<style\b[^>]{0,500}>(.*?)(?:</style|\Z)", html, re.IGNORECASE | re.DOTALL):
        css = re.sub(r"/\*.*?(?:\*/|\Z)", "", css, flags=re.DOTALL)
        for rule in css.split("}"):
            before, _, body = rule.rpartition("{")
            if before and HIDING_CSS.search(body):
                selectors = before.rpartition("{")[2].split(",")  # drop an enclosing @media
                found |= {x.strip() for x in selectors if re.fullmatch(r"\s*[.#][\w-]+\s*", x)}
    return found


@dataclass
class Hidden:
    line: int
    rule: str
    parts: list[str]

    @property
    def text(self) -> str:
        return "".join(self.parts)


class PageParser(HTMLParser):
    """Split a page into visible text and hidden pieces."""

    def __init__(self, selectors: set[str], extra_classes: set[str]) -> None:
        super().__init__(convert_charrefs=True)
        self.selectors = selectors
        self.classes = HIDDEN_CLASSES | extra_classes
        self.stack: list[str] = []
        self.open: Counter[str] = Counter()  # same content as the stack, for fast lookups
        self.hidden_depth: int | None = None  # stack size at the outermost hidden element
        self.current: Hidden | None = None
        self.hidden: list[Hidden] = []
        self.visible: list[str] = []

    def reason_hidden(self, tag: str, attrs: dict[str, str]) -> bool:
        style = attrs.get("style", "")
        classes = attrs.get("class", "")
        if tag in {"template", "noscript"} or "hidden" in attrs or HIDING_CSS.search(style):
            return True
        color, background = COLOR.search(style), BACKGROUND.search(style)
        if color and background and color[1].strip().lower() == background[1].strip().lower():
            return True
        if self.classes & set(classes.split()) and not RESPONSIVE_SHOW.search(classes):
            return True
        names = {f".{c}" for c in classes.split()} | {f"#{attrs.get('id', '')}"}
        return bool(names & self.selectors)

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        attrs = {name: value or "" for name, value in reversed(attrs_list)}
        if tag in AUTO_CLOSE and self.stack and self.stack[-1] == tag:
            self.handle_endtag(tag)
        line = self.getpos()[0]
        for name in TEXT_ATTRIBUTES:
            if len(attrs.get(name, "")) >= 20:
                self.hidden.append(Hidden(line, "html-attribute", [attrs[name]]))
        if tag == "input" and attrs.get("type", "").lower() == "hidden" and len(attrs.get("value", "")) >= 20:
            self.hidden.append(Hidden(line, "html-attribute", [attrs["value"]]))
        if tag in BLOCK:
            self.write("\n")
        if tag in VOID:
            return
        self.stack.append(tag)
        self.open[tag] += 1
        if self.hidden_depth is None and self.reason_hidden(tag, attrs):
            rule = "gitlab-ai-context" if attrs.get("data-testid") == "ai-context" else "hidden-element"
            self.hidden_depth = len(self.stack)
            self.current = Hidden(line, rule, [])

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)  # browsers ignore "/>" on non-void elements

    def handle_endtag(self, tag: str) -> None:
        if not self.open[tag]:
            return
        while self.stack:
            closed = self.stack.pop()
            self.open[closed] -= 1
            if self.hidden_depth is not None and len(self.stack) < self.hidden_depth:
                self.finish_hidden()
            if closed == tag:
                break
        if tag in BLOCK:
            self.write("\n")

    def finish_hidden(self) -> None:
        if self.current and self.current.text.strip():
            self.hidden.append(self.current)
        self.current, self.hidden_depth = None, None

    def write(self, data: str) -> None:
        if self.stack and self.stack[-1] in NOT_TEXT:
            return
        if self.current is not None:
            self.current.parts.append(data)
        else:
            self.visible.append(data)

    def handle_data(self, data: str) -> None:
        self.write(data)

    def handle_comment(self, data: str) -> None:
        self.hidden.append(Hidden(self.getpos()[0], "html-comment", [data]))

    def close(self) -> None:
        super().close()
        self.finish_hidden()


def parse_page(html: str, extra_classes: set[str]) -> PageParser:
    parser = PageParser(hidden_selectors(html), extra_classes)
    parser.feed(html)
    parser.close()
    return parser


def split_gitlab_block(item: Hidden) -> Iterator[tuple[Hidden, str]]:
    """Separate GitLab's own text from the group-written part added in 19.4."""
    own, marker, custom = item.text.partition("Custom instructions:")
    yield Hidden(item.line, item.rule, [own]), "low"
    if marker and custom.strip():
        yield Hidden(item.line, "gitlab-custom-instructions", [custom]), "medium"


# -------------------------------------------------------------------- Markdown

# Whichever starts first wins: a comment inside code is code, and the reverse.
CODE_OR_COMMENT = re.compile(
    r"(?P<comment><!--.*?(?:-->|\Z))"
    r"|^ {0,3}(?P<fence>`{3,}|~{3,})[^\n]*(?:\n.*?(?:^ {0,3}(?P=fence)[`~]*[ \t]*$|\Z)|\Z)"
    r"|(?<!`)(?P<ticks>`{1,8})(?!`)[^\n]{0,1000}?[^`\n](?P=ticks)(?!`)",
    re.DOTALL | re.MULTILINE,
)
LINK_COMMENT = re.compile(r"^ {0,3}\[[^\]\n]*\]:\s*(?:#|<>)\s*[\"'(](.*)[\"')]\s*$", re.MULTILINE)


def blank_code(text: str) -> str:
    """Blank out code, which is displayed as written. Offsets stay the same."""
    return CODE_OR_COMMENT.sub(
        lambda m: m[0] if m["comment"] else re.sub(r"[^\n]", " ", m[0]), text
    )


# ------------------------------------------------------------ invisible Unicode

TAG_RUN = re.compile("[\U000e0000-\U000e007f]+")
SELECTOR_RUN = re.compile("[︀-️\U000e0100-\U000e01ef]{4,}")
ZERO_WIDTH_RUN = re.compile("[​-‍⁠-⁤﻿]{8,}")
BIDI_OVERRIDE = re.compile("[‭‮]")
INVISIBLE = re.compile(
    "[​⁠-⁤﻿‪-‮⁦-⁩]|[‌‍]{2,}"
    "|[︀-️\U000e0100-\U000e01ef]{2,}"
)


def is_flag(text: str, start: int) -> bool:
    """Tag characters are legitimate right after the black flag emoji."""
    return start > 0 and text[start - 1] == "\U0001f3f4"


def decode_selectors(run: str) -> str:
    data = bytes(ord(c) - 0xFE00 if ord(c) < 0xFE10 else ord(c) - 0xE0100 + 16 for c in run)
    return data.decode("utf-8", errors="replace")


def invisible_unicode(text: str) -> Iterator[tuple[int, str, str, str]]:
    """Yield (offset, rule, minimum severity, decoded text)."""
    for m in TAG_RUN.finditer(text):
        if not is_flag(text, m.start()):
            decoded = "".join(chr(ord(c) - 0xE0000) for c in m[0] if ord(c) >= 0xE0020)
            yield m.start(), "unicode-tags", "high", decoded or f"{len(m[0])} tag characters"
    for m in SELECTOR_RUN.finditer(text):
        yield m.start(), "unicode-variation-selectors", "high", decode_selectors(m[0])
    for m in ZERO_WIDTH_RUN.finditer(text):
        yield m.start(), "zero-width-run", "medium", f"{len(m[0])} zero-width characters in a row"
    first_bidi = BIDI_OVERRIDE.search(text)
    if first_bidi:
        count = len(BIDI_OVERRIDE.findall(text))
        yield first_bidi.start(), "bidi-override", "medium", f"{count} text direction override(s)"


def strip_invisible(text: str) -> str:
    text = TAG_RUN.sub(lambda m: m[0] if is_flag(text, m.start()) else "", text)
    return INVISIBLE.sub("", text)


# -------------------------------------------------------------------- scanning


def kind_of(name: str, content: str) -> str:
    path = Path(name)
    if path.suffix.lower() in HTML_SUFFIXES:
        return "html"
    if path.suffix.lower() in MARKDOWN_SUFFIXES or path.name in MARKDOWN_NAMES:
        return "markdown"
    return "html" if re.match(r"\s*(?:<!doctype html|<html\b)", content, re.IGNORECASE) else "text"


def scan_text(
    source: str, content: str, kind: str | None = None, extra_classes: frozenset[str] = frozenset()
) -> list[Finding]:
    kind = kind or kind_of(source, content)
    findings: list[Finding] = []

    def add(line: int, rule: str, text: str, floor: str = "low") -> None:
        severity, reasons = classify(text, for_agents=rule.startswith("gitlab-"))
        findings.append(Finding(source, line, at_least(severity, floor), rule, reasons, excerpt(text)))

    if kind in {"html", "markdown"}:
        markup = blank_code(content) if kind == "markdown" else content
        for item in parse_page(markup, set(extra_classes)).hidden:
            if item.rule == "gitlab-ai-context":
                for part, floor in split_gitlab_block(item):
                    add(part.line, part.rule, part.text, floor)
            elif item.text.strip():
                add(item.line, item.rule, item.text)
        if kind == "markdown":
            for match in LINK_COMMENT.finditer(markup):
                add(content.count("\n", 0, match.start()) + 1, "markdown-comment", match[1])
    for offset, rule, floor, decoded in invisible_unicode(content):
        add(content.count("\n", 0, offset) + 1, rule, decoded, floor)
    return sorted(findings, key=lambda f: (f.line, f.rule))


def visible_text(source: str, content: str, kind: str | None = None,
                 extra_classes: frozenset[str] = frozenset()) -> str:
    """Return what a person would see: page text, or a file without its hidden parts."""
    kind = kind or kind_of(source, content)
    if kind == "html":
        text = "".join(parse_page(content, set(extra_classes)).visible)
        lines = (" ".join(line.split()) for line in text.split("\n"))
        content = "\n".join(line for line in lines if line) + "\n"
    elif kind == "markdown":
        masked = blank_code(content)  # same length, so offsets carry over
        spans = [m.span() for m in re.finditer(r"<!--.*?(?:-->|\Z)", masked, re.DOTALL)]
        spans += [m.span() for m in LINK_COMMENT.finditer(masked)]
        for start, end in sorted(spans, reverse=True):
            content = content[:start] + content[end:]
    return strip_invisible(content)


# ------------------------------------------------------------------ input, CLI


def decode(data: bytes, name: str) -> str | None:
    if len(data) > MAX_FILE:
        raise ValueError(f"{name}: larger than {MAX_FILE // 1024**2} MiB")
    return None if b"\0" in data[:8192] else data.decode("utf-8", errors="replace")


def load(path: str, exclude: list[str]) -> Iterator[tuple[str, str]]:
    if path == "-":
        content = decode(sys.stdin.buffer.read(MAX_FILE + 1), "stdin")
        if content is not None:
            yield "stdin", content
        return
    if not os.path.isdir(path):
        with open(path, "rb") as stream:
            content = decode(stream.read(MAX_FILE + 1), path)
        if content is not None:
            yield path, content
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            full = os.path.join(root, name)
            relative = os.path.relpath(full, path)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            if any(fnmatch.fnmatch(relative, pattern) for pattern in exclude):
                continue
            if os.path.getsize(full) > MAX_FILE:
                print(f"warning: skipped {full}: too large", file=sys.stderr)
                continue
            yield from load(full, exclude)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hidden_agent_text.py",
        description="Find text that an AI agent reads but a person does not see.",
        epilog="Exit codes: 0 = nothing at or above --fail-on, 1 = findings, 2 = error.",
    )
    parser.add_argument("paths", nargs="+", help="file, directory, or - for stdin")
    parser.add_argument("--type", choices=("html", "markdown", "text"), help="default: detect per file")
    parser.add_argument("--visible", action="store_true",
                        help="print the visible text of ONE document instead of a report")
    parser.add_argument("--all", action="store_true", help="also list low findings")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="medium", help="default: medium")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                        help="skip matching paths, relative to the scanned directory (repeatable)")
    parser.add_argument("--ignore-rule", action="append", default=[], metavar="RULE",
                        help="do not report this rule (repeatable)")
    parser.add_argument("--hidden-class", action="append", default=[], metavar="CLASS",
                        help="additional CSS class that hides an element (repeatable)")
    parser.add_argument("--json", action="store_true", help="write JSON to stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.visible and (len(args.paths) != 1 or os.path.isdir(args.paths[0])):
        parser.error("--visible takes exactly one file, or - for stdin")
    classes = frozenset(args.hidden_class)
    findings: list[Finding] = []
    scanned = 0
    try:
        for path in args.paths:
            for source, content in load(path, args.exclude):
                scanned += 1
                if args.visible:
                    sys.stdout.write(visible_text(source, content, args.type, classes))
                else:
                    findings += scan_text(source, content, args.type, classes)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not scanned:
        print("error: no readable text files found", file=sys.stderr)
        return 2
    if args.visible:
        return 0

    findings = [f for f in findings if f.rule not in args.ignore_rule]
    shown = [f for f in findings if args.all or args.fail_on == "low" or f.severity != "low"]
    if args.json:
        print(json.dumps({"scanned": scanned, "findings": [asdict(f) for f in shown]}, indent=2))
    else:
        for f in shown:
            reasons = f"  ({'; '.join(f.reasons)})" if f.reasons else ""
            print(f"{f.severity.upper():6} {f.source}:{f.line}  {f.rule}{reasons}\n       {f.text}")
        quiet = len(findings) - len(shown)
        note = f", {quiet} low not shown (use --all)" if quiet else ""
        print(f"{scanned} file(s) scanned, {len(shown)} finding(s){note}")
    threshold = SEVERITIES.index(args.fail_on)
    return int(any(SEVERITIES.index(f.severity) >= threshold for f in findings))


if __name__ == "__main__":
    sys.exit(main())
