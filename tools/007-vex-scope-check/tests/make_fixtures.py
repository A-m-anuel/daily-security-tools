"""Build the synthetic fixtures. Only the CVE and its GHSA alias are real."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).parent / "fixtures"
CVE, GHSA = "CVE-2020-14343", "GHSA-8q59-q68h-6hv4"


def statement(product: str, status: str = "fixed", *, subs: tuple[str, ...] = (),
              aliases: tuple[str, ...] = (GHSA,)) -> dict[str, Any]:
    item: dict[str, Any] = {"@id": product}
    if subs:
        item["subcomponents"] = [{"@id": sub} for sub in subs]
    result: dict[str, Any] = {"vulnerability": {"name": CVE, "aliases": list(aliases)},
                              "products": [item], "status": status}
    if status == "not_affected":
        result["justification"] = "vulnerable_code_not_in_execute_path"
    return result


def vex(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.com/vex/1",
            "author": "Example Security", "timestamp": "2026-12-21T00:00:00Z", "version": 1,
            "statements": list(statements)}


def sbom(*purls: str, root: str = "") -> dict[str, Any]:
    result: dict[str, Any] = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [{"type": "library", "name": p, "purl": p} for p in purls]}
    if root:
        result["metadata"] = {"component": {"type": "container", "name": "app", "purl": root}}
    return result


def main() -> None:
    documents = {
        "good.openvex.json": vex(statement("pkg:pypi/pyyaml@5.3.1+acme1")),
        "bad.openvex.json": vex(
            statement("pkg:pypi/pyyaml"),
            statement("pkg:pypi/pyyaml@5.3.1"),
            statement("pkg:deb/ubuntu/python3-yaml@5.3.1-1ubuntu0.1?upstream=pyyaml", aliases=()),
        ),
        "app.cdx.json": sbom("pkg:pypi/PyYAML@5.3.1%2Bacme1", "pkg:pypi/requests@2.32.0",
                             "pkg:deb/ubuntu/python3-yaml@5.3.1-1ubuntu0.1?arch=amd64"),
        "vulnerable.cdx.json": sbom("pkg:pypi/pyyaml@5.3", "pkg:pypi/requests@2.32.0"),
    }
    FIXTURES.mkdir(exist_ok=True)
    for name, document in documents.items():
        (FIXTURES / name).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
