# p256-chain-check

Finds TLS certificates that Chrome will reject from 15 March 2027 because a CA in their chain has an ECDSA P-256 key, even when that CA's certificate is missing from your file.

## The gap

In early December 2026, Google announced that Chrome will stop accepting chains to a Chrome Root Store root that use a P-256 CA key. This covers roots, intermediates and cross-certificates, and takes effect at 00:00 UTC on 15 March 2027. Google says the date may move earlier [1]. Your own certificate's key does not matter: a P-256 server key is fine, as long as no CA above it uses P-256 [1][2].

Three things make this easy to miss:

- **The date of issue does not help.** A 90-day certificate issued from a P-256 CA since 15 December 2026 stops working before it expires [1].
- **The usual check looks at the wrong key.** Google's WE1 intermediate has a P-256 key under a P-384 root, so checking only the site key or only the root gives the wrong answer [1][2].
- **Servers normally do not send the root.** If the root is the P-256 one, nothing in your files shows its key.

Two other changes start on the same day. New public certificates can last 100 days at most, and they may allow server authentication only, so mutual TLS with public certificates ends at renewal [3][4].

## What it does

| Finding | Meaning | Severity |
|---|---|---|
| `p256-ca` | a CA in the chain has a P-256 key, and the certificate is still valid on the deadline | critical |
| `p256-ca-renewal` | same, but this certificate expires earlier; the renewal is the problem | high |
| `p256-ca-file` | a file with only CA certificates contains, or was signed by, a P-256 CA | high |
| `p256-ca-some-paths` | cross-signed: one path uses a P-256 CA, another does not | medium |
| `client-auth` | allows client authentication, which the renewal cannot | medium |
| `long-lifetime` | valid for more than 100 days and past 15 March 2027, so the replacement will be shorter | low |

**How it judges a CA that is not in the file.** An ECDSA signature is two numbers below the order of the signer's curve. With P-256 both always fit in 256 bits. With P-384 the chance of that is about 1 in 2^256. So the size of the signature on a certificate reveals the key size of whoever signed it. No trust store or network access is needed, and a leaf certificate alone is enough to judge the CA that issued it.

Issuers are matched by verifying the signature, not just the name.

## Install

Python 3.10 or newer and the `cryptography` package. The tool makes no network connections.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/005-p256-chain-check
python3 -m pip install -r requirements.txt
python3 p256_chain_check.py --help
```

## Usage

```bash
python3 p256_chain_check.py tests/fixtures/p256_root_not_served.pem
```

```text
CRITICAL p256-ca            api.example.com  (expires 2027-03-15)  tests/fixtures/p256_root_not_served.pem
         P-256 CA: Example P-256 Root. Chrome stops accepting this on 2027-03-15, before it expires
         path: leaf <- Example Issuing CA X (ECDSA secp384r1) <- Example P-256 Root (ECDSA P-256, inferred from its signature)
2 certificate(s) read, 1 finding(s)
```

**A live server.** This shows what the server really sends:

```bash
openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null 2>/dev/null \
  | python3 p256_chain_check.py -
```

**A folder of certificates.** Reads `.pem`, `.crt`, `.cer`, `.der`, `.txt` and `.json` files. Private keys in them are ignored.

```bash
python3 p256_chain_check.py /etc/letsencrypt/live
```

**Kubernetes TLS secrets.** The `jq` step leaves out the private keys, so they never reach the disk:

```bash
kubectl get secrets -A --field-selector type=kubernetes.io/tls -o json \
  | jq '{items: [.items[] | {metadata: (.metadata | {name, namespace}), data: {"tls.crt": .data["tls.crt"]}}]}' \
  > secrets.json
python3 p256_chain_check.py secrets.json
```

**Your own CA.** The rule is about chains to public roots in the Chrome Root Store. Pass your private roots so that chains to them are left out:

```bash
python3 p256_chain_check.py --private-root corp-root.pem certs/
```

Other options: `--json`, `--deadline 2027-02-01` (if Chrome moves the date), `--now DATE`, `--fail-on high`, `--strict` (exit code 2 when there are warnings but no failure).

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` error. Input without any certificate is an error, not a clean result.

## CI usage

Run it on a schedule as well as on changes, because a renewal can switch to another intermediate. Both examples expect the script under `tools/`.

**GitLab CI:**

```yaml
p256-chain-check:
  stage: test
  image: python:3.13
  variables:
    HOSTS: "example.com www.example.com"
  script:
    - pip install 'cryptography>=42'
    - mkdir -p chains
    - for h in $HOSTS; do openssl s_client -connect "$h:443" -servername "$h" -showcerts </dev/null > "chains/$h.pem"; done
    - for h in $HOSTS; do python3 tools/p256_chain_check.py --strict "chains/$h.pem"; done
```

**GitHub Actions:**

```yaml
name: p256-chain-check
on:
  schedule:
    - cron: "41 4 * * *"
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    env:
      HOSTS: "example.com www.example.com"
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      - run: python3 -m pip install 'cryptography>=42'
      - run: |
          mkdir -p chains
          for h in $HOSTS; do openssl s_client -connect "$h:443" -servername "$h" -showcerts </dev/null > "chains/$h.pem"; done
          for h in $HOSTS; do python3 tools/p256_chain_check.py --strict "chains/$h.pem"; done
```

## Limitations

- It judges the chain in the file. Servers can send different chains to different clients or regions, and the chain can change at renewal [2]. Behind a CDN you see the CDN's certificate, not your origin's.
- It does not know which roots are in the Chrome Root Store. A chain to your own CA is reported unless you pass `--private-root`. My sources disagree on whether private CAs are affected, so check Google's own text if you depend on one.
- When an issuer is missing, a CA certificate at the top of the chain is assumed to be signed by the root. If another intermediate is missing above it, a P-256 key further up goes unseen. A leaf without its intermediate gives a warning.
- A signature can show that the missing CA's key is 256 bits, not which 256-bit curve it is. I assume P-256.
- For cross-signed chains it cannot say which path Chrome will choose. My sources do not cover that.
- It does not check trust, revocation or host names, or whether a chain is otherwise valid.
- I could not open Google's announcement or the Chrome Root Program policy while building this. The rules come from articles that quote them, listed below.

## Checked against real certificates

On 19 December 2026 I ran it on the Ubuntu 24.04 CA bundle. It flagged three roots: Amazon Root CA 3, GlobalSign ECC Root CA R4 and e-Szigno Root CA 2017. On the chain served by `registry.npmjs.org` it flagged the WE1 intermediate. The chain served by `pypi.org` had no P-256 CA.

## If you find something

Ask your CA for a chain with P-384 or RSA CA keys, and reissue before the deadline. For ACME, change the CA, profile or preferred chain in the client configuration too, or the old chain comes back at the next renewal [5]. Then run the check again on the live server. Move mutual TLS to a private CA [3][5].

## Tests

```bash
python3 -m pytest -q
```

`tests/make_fixtures.py` regenerates the fixtures. They are synthetic, and their private keys are never saved.

## References

1. GetPageSpeed, [Chrome P-256 CA Distrust: Check Your Certificate Chain](https://www.getpagespeed.com/server-setup/security/chrome-p256-ca-distrust) (quotes Google's notice to CAs)
2. The Hacker News, [Google Chrome to Distrust P-256 CA Keys in March 2027](https://thehackernews.com/2026/12/google-chrome-to-distrust-p-256-ca-keys.html)
3. Sectigo, [Chrome Root Program: The case for bringing certificate issuance in-house](https://www.sectigo.com/blog/chrome-root-program-clientauth-private-pki)
4. DigiCert, [Sunsetting the client authentication EKU from DigiCert public TLS certificates](https://knowledge.digicert.com/alerts/sunsetting-client-authentication-eku-from-digicert-public-tls-certificates)
5. Encryption Consulting, [March 15, 2027 Certificate Changes: How to Find and Fix Affected TLS Certificates](https://www.encryptionconsulting.com/march-15-2027-certificate-changes-find-fix-tls/)
