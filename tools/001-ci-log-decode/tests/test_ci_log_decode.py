"""Tests use synthetic values only. Token-shaped strings are built at run time."""

import base64
import gzip
import hashlib
import io
import json
import sys
import zipfile
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ci_log_decode as cld  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
VALUE = "synthetic-not-a-real-password"
GITHUB_TOKEN = "gh" + "p_" + "A1b2" * 9


def b64(data: bytes | str) -> str:
    return base64.b64encode(data.encode() if isinstance(data, str) else data).decode()


def scan(text: str, **known: str) -> list[cld.Finding]:
    return cld.scan_text("log", text, known)


def rules(text: str, **known: str) -> set[tuple[str, str]]:
    return {(f.rule, f.encoding) for f in scan(text, **known)}


def noise(size: int) -> bytes:
    return b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(size // 32))


def test_chunked_payload_is_reassembled():
    findings = scan((FIXTURES / "chunked.log").read_text())
    assert [(f.rule, f.encoding, f.severity) for f in findings] == [
        ("credential-assignment", "base64+gzip", "critical")
    ]
    assert "DEMO_API_TOKEN" in findings[0].detail and "DEMO_DB_PASSWORD" in findings[0].detail
    assert findings[0].end_line > findings[0].line


def test_reversible_variants():
    found = {f.line: f.encoding for f in scan((FIXTURES / "variants.log").read_text())}
    assert found == {2: "hex", 3: "reversed+base64", 4: "separated", 5: "base64+base64"}


def test_clean_log_has_no_findings():
    assert scan((FIXTURES / "clean.log").read_text()) == []


@pytest.mark.parametrize(
    ("line", "encoding"),
    [
        (GITHUB_TOKEN, "plaintext"),
        (GITHUB_TOKEN[::-1], "reversed"),
        (b64(GITHUB_TOKEN), "base64"),
        (base64.urlsafe_b64encode(zlib.compress(GITHUB_TOKEN.encode())).decode(), "base64+zlib"),
        (b64(GITHUB_TOKEN.encode("utf-16-le")), "base64"),
        ("-".join(GITHUB_TOKEN), "separated"),
    ],
)
def test_token_rule_per_encoding(line, encoding):
    assert ("github-token", encoding) in rules(f"output: {line}\n")


def test_wrapped_base64_followed_by_ordinary_output():
    blob = base64.encodebytes(f"{'x' * 100} API_KEY={VALUE}".encode()).decode()
    assert ("credential-assignment", "base64") in rules(blob + "Done\n")


def test_numbered_prefixes_are_one_payload():
    blob = b64(gzip.compress(noise(300).hex().encode() + f" API_KEY={VALUE}".encode()))
    parts = [blob[i : i + 100] for i in range(0, len(blob), 100)]
    log = "\n".join(f"part{i}: {p}" for i, p in enumerate(parts))
    assert ("credential-assignment", "base64+gzip") in rules(log)


def test_truncated_gzip_is_still_searched():
    blob = b64(gzip.compress(f"API_KEY={VALUE} ".encode() + noise(3000).hex().encode()))
    assert ("credential-assignment", "base64+gzip") in rules(blob[: len(blob) // 2])


def test_kubernetes_secret_manifest():
    manifest = json.dumps({"kind": "Secret", "data": {"x": "eA=="}})
    assert ("kubernetes-secret", "base64") in rules(b64(manifest))


def test_known_value_without_recognisable_format():
    value = "plainwords-nothing-special"
    assert rules(b64(f"x {value} y")) == set()
    assert ("known-secret", "base64") in rules(b64(f"x {value} y"), MY_VAR=value)


def test_masked_values_are_ignored():
    assert rules(b64("DB_PASSWORD=*** and API_TOKEN=[MASKED]")) == set()


def test_undecodable_blob_is_medium():
    findings = scan("OUT::" + b64(noise(3200)))
    assert [(f.rule, f.severity) for f in findings] == [("opaque-blob", "medium")]


def test_undecodable_chunks_are_one_finding():
    blob = b64(noise(3200))
    log = "\n".join("OUT::" + blob[i : i + 1500] for i in range(0, len(blob), 1500))
    findings = scan(log)
    assert [(f.rule, f.line, f.end_line) for f in findings] == [("opaque-blob", 1, 3)]


def test_path_listing_is_not_a_blob():
    assert scan("\n".join(f"/usr/share/some/long/directory/name/file{i:04}" for i in range(100))) == []


def test_decompression_is_bounded(monkeypatch):
    monkeypatch.setattr(cld, "MAX_DECODED", 1000)
    name, out = cld.decompress(gzip.compress(b"a" * 1_000_000))
    assert name == "gzip" and len(out) == 1000


def test_cli_never_prints_values(capsys):
    paths = [str(FIXTURES / "chunked.log"), str(FIXTURES / "variants.log")]
    assert cld.main(paths) == 1
    assert cld.main([*paths, "--json"]) == 1
    assert VALUE not in capsys.readouterr().out


def test_cli_exit_codes(tmp_path, monkeypatch, capsys):
    assert cld.main([str(FIXTURES / "clean.log")]) == 0
    assert cld.main([str(tmp_path / "missing.log")]) == 2
    assert cld.main([str(tmp_path)]) == 2
    monkeypatch.delenv("NOT_SET", raising=False)
    assert cld.main([str(FIXTURES / "clean.log"), "--env", "NOT_SET"]) == 2
    blob = tmp_path / "blob.log"
    blob.write_text(b64(noise(3200)))
    assert cld.main([str(blob)]) == 0
    assert cld.main([str(blob), "--fail-on", "medium"]) == 1


def test_cli_reads_zip_gz_and_stdin(tmp_path, monkeypatch, capsys):
    data = (FIXTURES / "variants.log").read_bytes()
    archive = tmp_path / "logs.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("build/1_run.txt", data)
    packed = tmp_path / "job.log.gz"
    packed.write_bytes(gzip.compress(data))
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    assert cld.main([str(archive), str(packed), "-", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["scanned"] == 3 and len(report["findings"]) == 12
