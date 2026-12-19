from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).parent.parent))
sys.path.insert(0, str(Path(__file__).parent))

import make_fixtures as mf  # noqa: E402
import p256_chain_check as pcc  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


def run(capsys, *args: str) -> tuple[int, dict]:
    code = pcc.main([*args, "--json", "--now", "2026-12-19"])
    return code, json.loads(capsys.readouterr().out)


def rules(report: dict) -> list[str]:
    return [f["rule"] for f in report["findings"]]


@pytest.mark.parametrize(
    ("name", "expected", "code"),
    [
        ("p256_intermediate.pem", ["p256-ca"], 1),
        ("p256_root_not_served.pem", ["p256-ca"], 1),
        ("expires_before_deadline.pem", ["p256-ca-renewal"], 1),
        ("cross_signed.pem", ["p256-ca-some-paths"], 1),
        ("clean_p256_leaf.pem", [], 0),
        ("leaf_only_bad.pem", ["p256-ca"], 1),
        ("client_auth.pem", ["client-auth", "long-lifetime"], 1),
        ("chain_only.pem", ["p256-ca-file"], 1),
    ],
)
def test_fixture(capsys, name, expected, code):
    got, report = run(capsys, str(FIXTURES / name))
    assert (rules(report), got) == (expected, code)
    assert report["warnings"] == []


def test_root_that_is_not_served_is_named_and_marked_inferred(capsys):
    _, report = run(capsys, str(FIXTURES / "p256_root_not_served.pem"))
    assert report["findings"][0]["path"][-1] == "Example P-256 Root (ECDSA P-256, inferred from its signature)"


def test_leaf_alone_is_not_reported_as_clean(capsys):
    code, report = run(capsys, str(FIXTURES / "leaf_only_ok.pem"), "--strict")
    assert code == 2
    assert "intermediate missing" in report["warnings"][0]


def test_full_chain_elsewhere_clears_the_incomplete_warning(capsys):
    code, report = run(capsys, str(FIXTURES / "leaf_only_ok.pem"), str(FIXTURES / "clean_p256_leaf.pem"), "--strict")
    assert (code, report["warnings"]) == (0, [])


def test_private_root_is_out_of_scope(capsys):
    code, report = run(capsys, str(FIXTURES / "p256_root_not_served.pem"),
                       "--private-root", str(FIXTURES / "private_root.pem"))
    assert (code, report["findings"]) == (0, [])
    assert "private root" in report["warnings"][0]


def test_earlier_deadline_changes_the_verdict(capsys):
    _, report = run(capsys, str(FIXTURES / "expires_before_deadline.pem"), "--deadline", "2027-01-15")
    assert rules(report) == ["p256-ca"]


def test_kubernetes_secrets(capsys):
    code, report = run(capsys, str(FIXTURES / "secrets.json"))
    assert code == 1
    assert [f["source"].rsplit(":", 1)[1] for f in report["findings"]] == ["web/shop-tls"]


def test_s_client_output_on_stdin(capsys, monkeypatch):
    noisy = b"CONNECTED(00000003)\n 0 s:CN=x\n" + (FIXTURES / "p256_intermediate.pem").read_bytes() + b"DONE\n"
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(noisy)))
    assert run(capsys, "-")[0] == 1


def test_expired_certificate_is_a_warning(capsys):
    code = pcc.main([str(FIXTURES / "p256_intermediate.pem"), "--now", "2027-04-01"])
    out = capsys.readouterr()
    assert code == 0 and "expired on 2027-03-15" in out.err


def test_same_name_with_another_key_is_not_an_issuer():
    good, fake = mf.new_key(mf.P384), mf.new_key(mf.P256)
    leaf = mf.make("a.example.com", mf.new_key(mf.P256), "CA", good, False)
    impostor = mf.make("CA", fake, "CA", fake, True)
    (path,) = pcc.build_paths(leaf, [leaf, impostor], [])
    assert path.weak == [] and not path.complete


@pytest.mark.parametrize(("curve", "weak"), [(ec.SECP256R1(), True), (ec.SECP384R1(), False), (ec.SECP521R1(), False)])
def test_signature_size_reveals_the_issuer_curve(curve, weak):
    key = mf.new_key(curve)
    for _ in range(25):
        cert = mf.make("a.example.com", key, "CA", key, False)
        assert pcc.signer_key(cert).weak is weak


def test_bad_input_is_an_error(capsys, tmp_path):
    empty, broken = tmp_path / "empty.pem", tmp_path / "broken.pem"
    empty.write_text("nothing here")
    broken.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    for target in (empty, broken, tmp_path / "missing.pem", tmp_path):
        assert pcc.main([str(target)]) == 2
        assert capsys.readouterr().err.startswith("error:")


def test_control_characters_in_names_are_replaced(capsys, tmp_path):
    key = mf.new_key(mf.P256)
    cert = mf.make("CA\x1b[2J", key, "CA\x1b[2J", key, True)
    (tmp_path / "x.pem").write_bytes(mf.pem(cert))
    pcc.main([str(tmp_path), "--now", "2026-12-19"])
    assert "\x1b" not in capsys.readouterr().out


def test_fixtures_hold_no_private_keys():
    for file in FIXTURES.iterdir():
        assert b"PRIVATE KEY" not in file.read_bytes()
    assert isinstance(pcc.parse_certs((FIXTURES / "chain_only.pem").read_bytes(), "x")[0], x509.Certificate)
