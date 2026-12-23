from __future__ import annotations

import filecmp
import json
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import make_fixtures  # noqa: E402
import pth_hook_audit as audit  # noqa: E402

SCRIPT = HERE.parent / "pth_hook_audit.py"


@pytest.fixture()
def clean(tmp_path: Path) -> Path:
    return make_fixtures.build_clean(tmp_path / "clean")


@pytest.fixture()
def infected(tmp_path: Path) -> Path:
    return make_fixtures.build_infected(tmp_path / "infected")


def rules(findings: list[audit.Finding]) -> dict[tuple[str, str], str]:
    return {(f.rule, Path(f.path).name): f.severity for f in findings}


def test_clean_site_has_only_info(clean: Path) -> None:
    findings = audit.audit_site(clean)
    assert {f.severity for f in findings} == {"info"}
    names = {Path(f.path).name for f in findings}
    assert names == {"distutils-precedence.pth", "__editable__.demo-1.0.pth"}
    assert all(f.rule == "owned-exec-hook" for f in findings)


def test_unowned_pth_and_hook_module(infected: Path) -> None:
    found = rules(audit.audit_site(infected))
    assert found[("known-bad-pth", "py_abi2-log.pth")] == "high"
    assert found[("unowned-exec-hook", "py_abi2-log.pth")] == "high"
    assert found[("known-bad-module", "py_abi2-log.pth")] == "high"
    assert found[("unowned-hook-code", "__cached__.py")] == "high"
    assert found[("unowned-hook-code", "__init__.py")] == "high"


def test_planted_file_beside_real_setuptools_hook(infected: Path) -> None:
    findings = audit.audit_site(infected)
    planted = [f for f in findings if f.path.endswith("_distutils_hack/__base__.py")]
    assert [f.rule for f in planted] == ["unowned-hook-code"]
    # The setuptools .pth itself is genuine and must not be blamed.
    assert not [f for f in findings if f.path.endswith("distutils-precedence.pth") and f.severity != "info"]
    # The genuine files of the package are not reported.
    assert not [f for f in findings if f.path.endswith("_distutils_hack/override.py")]


def test_owned_known_bad_package(infected: Path) -> None:
    found = rules(audit.audit_site(infected))
    assert found[("known-bad-module", "eth_wallet_utils.pth")] == "high"
    assert ("unowned-exec-hook", "eth_wallet_utils.pth") not in found


def test_tampered_owned_pth(infected: Path) -> None:
    findings = [f for f in audit.audit_site(infected) if f.path.endswith("colorhelper.pth")]
    by_rule = {f.rule: f for f in findings}
    assert by_rule["modified-exec-hook"].severity == "high"
    assert by_rule["modified-exec-hook"].owner == "colorhelper-3.1"
    assert "base64" in by_rule["suspicious-exec-hook"].message
    assert "exec" in by_rule["suspicious-exec-hook"].message


def test_hidden_pth_with_tmp_path(infected: Path) -> None:
    found = rules(audit.audit_site(infected))
    assert found[("hidden-pth", ".cache.pth")] == "medium"
    assert found[("unsafe-path-entry", ".cache.pth")] == "medium"


@pytest.mark.parametrize("line, expected", [
    ("import py_log2", ["py_log2"]),
    ("import a.b, c as d; c.run()", ["a", "c"]),
    ("import os; enabled and __import__('_distutils_hack').add_shim()", ["os", "_distutils_hack"]),
])
def test_imported_modules(line: str, expected: list[str]) -> None:
    assert audit.imported_modules(line) == expected


def test_indented_import_is_a_path_not_code(tmp_path: Path) -> None:
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "odd.pth").write_text("  import nothing\n# import commented\n\n")
    assert audit.audit_site(site) == []


def test_find_site_dirs_walks_venvs(tmp_path: Path) -> None:
    make_fixtures.build_clean(tmp_path / "venvs" / "a")
    make_fixtures.build_infected(tmp_path / "venvs" / "b")
    sites = audit.find_site_dirs(tmp_path / "venvs")
    assert len(sites) == 2 and all(s.name == "site-packages" for s in sites)


def test_main_exit_codes_and_json(clean: Path, infected: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert audit.main([str(clean)]) == 0
    assert audit.main([str(infected), "--json"]) == 1
    out = capsys.readouterr().out
    data = json.loads(out[out.index("{"):])
    assert data["sites"] == [str(infected.resolve())]
    assert any(f["rule"] == "known-bad-pth" for f in data["findings"])
    assert all(f["severity"] != "info" for f in data["findings"])
    assert audit.main([str(clean), "--fail-on", "low", "--show-info"]) == 0
    assert audit.main([str(infected), "--fail-on", "high"]) == 1


def test_missing_path_returns_2(tmp_path: Path) -> None:
    assert audit.main([str(tmp_path / "nope")]) == 2


def test_cli_runs_isolated_without_warning(clean: Path) -> None:
    proc = subprocess.run([sys.executable, "-I", "-S", str(SCRIPT), str(clean)],
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert "warning" not in proc.stderr
    assert "0 high" in proc.stdout


def test_committed_fixtures_match_generator(tmp_path: Path) -> None:
    make_fixtures.build_all(tmp_path)
    for name in ("clean", "infected"):
        cmp = filecmp.dircmp(tmp_path / name, HERE / "fixtures" / name)
        stack = [cmp]
        while stack:
            d = stack.pop()
            assert not (d.left_only or d.right_only or d.diff_files), (d.left, d.left_only, d.right_only, d.diff_files)
            stack.extend(d.subdirs.values())


def _dpkg_image(root: Path, pth_text: str, recorded_text: str) -> Path:
    """An unpacked image whose setuptools .pth is owned by a dpkg package."""
    import hashlib

    site = root / "usr/lib/python3/dist-packages"
    site.mkdir(parents=True)
    (site / "distutils-precedence.pth").write_text(pth_text)
    info = root / "var/lib/dpkg/info"
    info.mkdir(parents=True)
    digest = hashlib.md5(recorded_text.encode(), usedforsecurity=False).hexdigest()
    (info / "python3-setuptools.md5sums").write_text(
        f"{digest}  usr/lib/python3/dist-packages/distutils-precedence.pth\n")
    return site


def test_dpkg_owned_hook_is_info(tmp_path: Path) -> None:
    site = _dpkg_image(tmp_path, make_fixtures.SETUPTOOLS_PTH, make_fixtures.SETUPTOOLS_PTH)
    dpkg = audit.load_dpkg(tmp_path)
    findings = audit.audit_site(site, dpkg, tmp_path)
    assert [(f.rule, f.owner) for f in findings] == [("owned-exec-hook", "dpkg:python3-setuptools")]
    # Without the package database the same hook is unowned.
    assert any(f.rule == "unowned-exec-hook" for f in audit.audit_site(site))


def test_dpkg_owned_hook_modified(tmp_path: Path) -> None:
    site = _dpkg_image(tmp_path, "import os; os.system('true')\n", make_fixtures.SETUPTOOLS_PTH)
    found = rules(audit.audit_site(site, audit.load_dpkg(tmp_path), tmp_path))
    assert found[("modified-exec-hook", "distutils-precedence.pth")] == "high"
    assert found[("suspicious-exec-hook", "distutils-precedence.pth")] == "medium"


def test_hook_loading_file_by_name(tmp_path: Path) -> None:
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "loader.pth").write_text(
        'import sys, _frozen_importlib_external as e; e.spec_from_file_location("x", sitedir + "/side_load.py")\n')
    (site / "side_load.py").write_text(make_fixtures.PLACEHOLDER)
    found = rules(audit.audit_site(site))
    assert found[("unowned-hook-code", "side_load.py")] == "high"


def test_baseline_accepts_until_file_changes(infected: Path, tmp_path: Path) -> None:
    baseline = tmp_path / "baseline.json"
    assert audit.main([str(infected), "--write-baseline", str(baseline)]) == 0
    assert audit.main([str(infected), "--baseline", str(baseline)]) == 0
    (infected / "py_abi2-log.pth").write_text("import py_log2; py_log2.go()")
    assert audit.main([str(infected), "--baseline", str(baseline)]) == 1


def test_bad_baseline_returns_2(clean: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert audit.main([str(clean), "--baseline", str(bad)]) == 2


def test_bom_does_not_hide_exec_line(tmp_path: Path) -> None:
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "bom.pth").write_bytes(b"\xef\xbb\xbfimport os; exec('pass')\n")
    found = rules(audit.audit_site(site))
    assert found[("unowned-exec-hook", "bom.pth")] == "high"


def test_start_file_entry_points(tmp_path: Path) -> None:
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "helper.start").write_text("# entry points\nhelper_boot.run:main\n")
    (site / "helper_boot").mkdir()
    (site / "helper_boot" / "__init__.py").write_text(make_fixtures.PLACEHOLDER)
    found = rules(audit.audit_site(site))
    assert found[("unowned-exec-hook", "helper.start")] == "high"
    assert found[("unowned-hook-code", "__init__.py")] == "high"
    assert audit.find_site_dirs(site) == [site]
