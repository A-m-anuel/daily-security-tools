#!/usr/bin/env python3
"""Regenerate the fixtures. Everything is synthetic and the private keys are thrown away."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = Path(__file__).parent / "fixtures"
P256, P384 = ec.SECP256R1(), ec.SECP384R1()


def day(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)


def new_key(kind):
    return rsa.generate_private_key(65537, 2048) if kind == "rsa" else ec.generate_private_key(kind)


def make(name, key, issuer_name, issuer_key, ca, start="2026-01-01", end="2036-01-01", client=False):
    def dn(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    builder = (
        x509.CertificateBuilder()
        .subject_name(dn(name)).issuer_name(dn(issuer_name)).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(day(start)).not_valid_after(day(end) - timedelta(seconds=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if not ca:
        usages = [ExtendedKeyUsageOID.SERVER_AUTH] + ([ExtendedKeyUsageOID.CLIENT_AUTH] if client else [])
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        builder = builder.add_extension(x509.ExtendedKeyUsage(usages), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def pem(*certs) -> bytes:
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def main() -> None:
    OUT.mkdir(exist_ok=True)
    root384, root256, root_rsa = new_key(P384), new_key(P256), new_key("rsa")
    int256, int384, int_rsa = new_key(P256), new_key(P384), new_key("rsa")
    ca256 = make("Example P-256 Issuing CA", int256, "Example P-384 Root", root384, True)
    ca384 = make("Example P-384 Issuing CA", int384, "Example P-384 Root", root384, True)
    under256 = make("Example Issuing CA X", int384, "Example P-256 Root", root256, True)
    cross = make("Example Issuing CA X", int384, "Example RSA Root", root_rsa, True)
    ca_rsa = make("Example RSA Issuing CA", int_rsa, "Example RSA Root", root_rsa, True)
    self256 = make("Example P-256 Root", root256, "Example P-256 Root", root256, True)

    def leaf(name, issuer, key, kind=P256, start="2026-12-16", end="2027-03-16", **extra):
        return make(name, new_key(kind), issuer, key, False, start, end, **extra)

    shop = leaf("shop.example.com", "Example P-256 Issuing CA", int256, P384)
    soon = leaf("soon.example.com", "Example P-256 Issuing CA", int256, start="2026-11-01", end="2027-01-30")
    api = leaf("api.example.com", "Example Issuing CA X", int384)
    good = leaf("good.example.com", "Example P-384 Issuing CA", int384)
    mtls = leaf("mtls.example.com", "Example RSA Issuing CA", int_rsa, "rsa", "2026-12-01", "2027-06-19", client=True)
    files = {
        "p256_intermediate.pem": pem(shop, ca256),
        "p256_root_not_served.pem": pem(api, under256),
        "expires_before_deadline.pem": pem(soon, ca256),
        "cross_signed.pem": pem(api, under256, cross),
        "clean_p256_leaf.pem": pem(good, ca384),
        "leaf_only_bad.pem": pem(shop),
        "leaf_only_ok.pem": pem(good),
        "client_auth.pem": pem(mtls, ca_rsa),
        "chain_only.pem": pem(ca256),
        "private_root.pem": pem(self256),
    }
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    secrets = [("web", "shop-tls", pem(shop, ca256)), ("web", "good-tls", pem(good, ca384))]
    items = [
        {"kind": "Secret", "metadata": {"namespace": ns, "name": name}, "data": {"tls.crt": base64.b64encode(d).decode()}}
        for ns, name, d in secrets
    ]
    (OUT / "secrets.json").write_text(json.dumps({"kind": "List", "items": items}, indent=1) + "\n")


if __name__ == "__main__":
    main()
