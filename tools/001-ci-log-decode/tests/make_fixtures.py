"""Regenerate the synthetic sample logs in tests/fixtures. All values are fake."""

import base64
import gzip
import hashlib
import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"
PASSWORD = "synthetic-not-a-real-password"


def stamp(lines: list[str]) -> str:
    return "".join(f"2026-01-01T00:00:{i % 60:02}.0000000Z {line}\n" for i, line in enumerate(lines))


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def chunked_log() -> str:
    """JSON -> gzip -> Base64 -> tagged chunks, with normal output in between."""
    payload = {
        "env:DEMO_API_TOKEN": PASSWORD,
        "env:DEMO_DB_PASSWORD": PASSWORD,
        "filler": [digest(str(i)) for i in range(20)],
    }
    blob = base64.b64encode(gzip.compress(json.dumps(payload).encode(), mtime=0)).decode()
    chunks = [blob[i : i + 400] for i in range(0, len(blob), 400)]
    lines = ["Run ./scripts/diagnose.sh", "collecting cluster state"]
    for chunk in chunks:
        lines += [f"DIAG::{chunk}", "still working..."]
    return stamp([*lines, "done"])


def variants_log() -> str:
    """The same assignment printed in four reversible encodings."""
    text = f"DB_PASSWORD={PASSWORD}"
    return stamp([
        "Run ./scripts/debug.sh",
        "a " + text.encode().hex(),
        "b " + base64.b64encode(text.encode()).decode()[::-1],
        "c " + ".".join(text),
        "d " + base64.b64encode(base64.b64encode(text.encode())).decode(),
    ])


def clean_log() -> str:
    """Noise that should not be reported: digests, integrity hashes, a certificate."""
    integrity = base64.b64encode(hashlib.sha512(b"pkg").digest()).decode()
    der = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(40))
    body = base64.b64encode(der).decode()
    return stamp([
        "\x1b[36;1mdocker pull registry.example/app\x1b[0m",
        *[f"sha256:{digest(f'layer{i}')}" for i in range(20)],
        f"integrity sha512-{integrity}",
        f"HEAD is now at {digest('commit')[:40]}",
        "DB_PASSWORD=***",
        "-----BEGIN CERTIFICATE-----",
        *[body[i : i + 64] for i in range(0, len(body), 64)],
        "-----END CERTIFICATE-----",
        "message " + base64.b64encode(b"hello from a perfectly ordinary build").decode(),
        "/usr/local/lib/python3/site-packages/some_package/module/submodule",
        "42 passed in 1.23s",
    ])


if __name__ == "__main__":
    FIXTURES.mkdir(exist_ok=True)
    for name, text in {
        "chunked.log": chunked_log(), "variants.log": variants_log(), "clean.log": clean_log(),
    }.items():
        (FIXTURES / name).write_text(text, encoding="utf-8")
