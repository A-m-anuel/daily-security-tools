from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parent.parent)]

import make_fixtures as mk  # noqa: E402
import vex_scope_check as vsc  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
KEEP = f"{mk.CVE}=pkg:pypi/pyyaml@5.3.1"
APP = "pkg:oci/app@sha256:aa"


@pytest.fixture
def check(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    def run(statements: list[dict[str, Any]], *sboms: dict[str, Any],
            args: tuple[str, ...] = ()) -> tuple[int, list[dict[str, Any]]]:
        vex = tmp_path / "vex.json"
        vex.write_text(json.dumps(mk.vex(*statements)))
        argv = ["--json", str(vex), *args]
        for number, document in enumerate(sboms):
            path = tmp_path / f"sbom{number}.json"
            path.write_text(json.dumps(document))
            argv += ["--sbom", str(path)]
        code = vsc.main(argv)
        return code, json.loads(capsys.readouterr().out)["findings"]
    return run


def rules(findings: list[dict[str, Any]]) -> list[str]:
    return [f["rule"] for f in findings]


@pytest.mark.parametrize(("wanted", "component", "expected"), [
    ("pkg:pypi/pyyaml@5.3.1", "pkg:pypi/PyYAML@5.3.1", True),
    ("pkg:pypi/a_b@1", "pkg:pypi/a-b@1", True),
    ("pkg:pypi/pyyaml", "pkg:pypi/pyyaml@6.0", True),
    ("pkg:pypi/pyyaml@5.3.1", "pkg:pypi/pyyaml@5.3.1+acme1", False),
    ("pkg:pypi/pyyaml@5.3.1+acme1", "pkg:pypi/pyyaml@5.3.1%2Bacme1", True),
    ("pkg:pypi/pyyaml@5.3.1", "pkg:pypi/pyyaml", False),
    ("pkg:npm/%40scope/x@1", "pkg:npm/@scope/x@1", True),
    ("pkg:npm/%40scope/x", "pkg:npm/%40other/x@1", False),
    ("pkg:npm/x@1", "pkg:pypi/x@1", False),
    ("pkg:maven/g/a@1?classifier=x86", "pkg:maven/g/a@1?type=dll&classifier=x86", True),
    ("pkg:maven/g/a@1?classifier=x86", "pkg:maven/g/a@1", False),
    ("pkg:maven/g/a@1?classifier=x86", "pkg:maven/g/a@1?classifier=arm", False),
])
def test_purl_matching(wanted: str, component: str, expected: bool) -> None:
    assert vsc.purl_matches(vsc.parse_purl(wanted), vsc.parse_purl(component)) is expected


@pytest.mark.parametrize("raw", ["", "pyyaml", "https://example.com/x", "pkg:pypi", "pkg:pypi/@1"])
def test_invalid_purl(raw: str) -> None:
    with pytest.raises(ValueError):
        vsc.parse_purl(raw)


def test_no_version_lists_what_is_hidden(check) -> None:
    code, found = check([mk.statement("pkg:pypi/pyyaml")],
                        mk.sbom("pkg:pypi/pyyaml@5.3"), mk.sbom("pkg:pypi/pyyaml@6.0"))
    assert code == 1 and rules(found) == ["no-version"]
    assert found[0]["components"] == ["pkg:pypi/pyyaml@5.3", "pkg:pypi/pyyaml@6.0"]


def test_exact_statement_is_clean(check) -> None:
    assert check([mk.statement("pkg:pypi/pyyaml@5.4")], mk.sbom("pkg:pypi/pyyaml@5.4")) == (0, [])


@pytest.mark.parametrize("status", ["affected", "under_investigation"])
def test_other_statuses_hide_nothing(check, status: str) -> None:
    assert check([mk.statement("pkg:pypi/pyyaml", status)], args=("--keep", KEEP)) == (0, [])


def test_no_effect_reasons(check) -> None:
    code, found = check([mk.statement("pkg:pypi/pyyaml@5.3.1")],
                        mk.sbom("pkg:pypi/pyyaml@5.3.1+acme1"))
    assert code == 1 and rules(found) == ["no-effect"] and "5.3.1+acme1" in found[0]["message"]
    _, found = check([mk.statement("pkg:deb/ubuntu/y@1?upstream=z&arch=amd64")],
                     mk.sbom("pkg:deb/ubuntu/y@1?arch=amd64"))
    assert rules(found) == ["no-effect"] and found[0]["message"].endswith(": upstream")


def test_unrelated_package_is_low(check) -> None:
    code, found = check([mk.statement("pkg:pypi/other@1")], mk.sbom("pkg:pypi/pyyaml@5.4"))
    assert code == 0 and rules(found) == ["not-in-sbom"]


def test_keep(check) -> None:
    code, found = check([mk.statement("pkg:pypi/pyyaml@5.3.1")], args=("--keep", KEEP))
    assert code == 1 and rules(found) == ["hides-known"]
    # The alias counts, a different vulnerability or version does not.
    alias = f"{mk.GHSA.lower()}=pkg:pypi/pyyaml@5.3.1"
    assert rules(check([mk.statement("pkg:pypi/pyyaml@5.3.1")], args=("--keep", alias))[1]) == [
        "hides-known"]
    for other in ("CVE-1999-0001=pkg:pypi/pyyaml@5.3.1", f"{mk.CVE}=pkg:pypi/pyyaml@5.3"):
        assert check([mk.statement("pkg:pypi/pyyaml@5.3.1")], args=("--keep", other)) == (0, [])


def test_subcomponent_needs_its_product(check) -> None:
    st = [mk.statement(APP, "not_affected", subs=("pkg:pypi/pyyaml@5.3.1",))]
    here = mk.sbom("pkg:pypi/pyyaml@5.3.1", root=APP)
    elsewhere = mk.sbom("pkg:pypi/pyyaml@5.3.1", root="pkg:oci/app@sha256:bb")
    assert check(st, here) == (0, [])
    assert rules(check(st, here, args=("--keep", KEEP))[1]) == ["hides-known"]
    _, found = check(st, elsewhere, args=("--keep", KEEP))
    assert rules(found) == ["no-effect"] and found[0]["target"] == APP


def test_subcomponent_versions(check) -> None:
    st = [mk.statement("pkg:oci/app", "not_affected", subs=("pkg:pypi/pyyaml",))]
    assert rules(check(st)[1]) == ["no-version", "all-releases"]


def test_missing_ids_only_for_language_packages(check) -> None:
    assert rules(check([mk.statement("pkg:pypi/pyyaml@5.4", aliases=())])[1]) == ["one-id"]
    assert check([mk.statement("pkg:deb/ubuntu/y@1", aliases=())]) == (0, [])


def test_unusable_products(check) -> None:
    empty = mk.statement("x")
    empty["products"] = []
    code, found = check([mk.statement("https://example.com/app"), empty])
    assert code == 1 and rules(found) == ["no-purl", "no-product"]


def test_purl_in_identifiers_and_old_format(check) -> None:
    modern = mk.statement("https://example.com/app")
    modern["products"][0]["identifiers"] = {"purl": "pkg:pypi/pyyaml"}
    assert rules(check([modern])[1]) == ["no-version"]
    old = {"vulnerability": mk.CVE, "products": [APP], "status": "fixed",
           "subcomponents": ["pkg:pypi/pyyaml"]}
    assert rules(check([old])[1]) == ["no-version", "one-id"]


def test_nested_components(tmp_path: Path) -> None:
    document = mk.sbom("pkg:npm/a@1")
    document["components"][0]["components"] = [{"name": "b", "purl": "pkg:npm/b@1"}, {"name": "c"}]
    path = tmp_path / "s.json"
    path.write_text(json.dumps(document))
    result = vsc.load_sbom(path)
    assert [p.raw for p in result.purls] == ["pkg:npm/a@1", "pkg:npm/b@1"] and result.skipped == 1


@pytest.mark.parametrize("content", [
    "", "[]", "{}", '{"@context": "https://openvex.dev/ns/v0.2.0"}',
    '{"@context": "openvex", "statements": {}}',
    '{"@context": "openvex", "statements": [{"status": "ok", "vulnerability": "X"}]}',
    '{"@context": "openvex", "statements": [{"status": "fixed", "vulnerability": {}}]}',
])
def test_bad_vex_is_an_error(tmp_path: Path, content: str) -> None:
    path = tmp_path / "v.json"
    path.write_text(content)
    assert vsc.main([str(path)]) == 2


@pytest.mark.parametrize("document", [{}, mk.sbom(), {"bomFormat": "CycloneDX", "components": {}}])
def test_bad_sbom_is_an_error(tmp_path: Path, document: dict[str, Any]) -> None:
    path = tmp_path / "s.json"
    path.write_text(json.dumps(document))
    assert vsc.main([str(FIXTURES / "good.openvex.json"), "--sbom", str(path)]) == 2


def test_keep_needs_a_version() -> None:
    with pytest.raises(SystemExit) as exc:
        vsc.main([str(FIXTURES / "good.openvex.json"), "--keep", f"{mk.CVE}=pkg:pypi/pyyaml"])
    assert exc.value.code == 2


def test_fixture_files(capsys: pytest.CaptureFixture[str]) -> None:
    app = ["--sbom", str(FIXTURES / "app.cdx.json"), "--keep", KEEP]
    assert vsc.main([str(FIXTURES / "good.openvex.json"), *app]) == 0
    capsys.readouterr()
    assert vsc.main([str(FIXTURES / "bad.openvex.json"), *app]) == 1
    out = capsys.readouterr().out
    assert all(rule in out for rule in ("hides-known", "no-version", "no-effect"))


def test_fail_on(check) -> None:
    st = [mk.statement("pkg:pypi/pyyaml")]
    assert check(st, args=("--fail-on", "critical"))[0] == 0
    assert check(st, args=("--fail-on", "high"))[0] == 1
