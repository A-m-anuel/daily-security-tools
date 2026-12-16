# entra-eviction-check

Finds suspicious device registrations in exported Microsoft Entra ID logs, and checks whether each one was really removed or only looks that way.

## The gap

In November 2026, Huntress saw 468 rogue device registrations across 326 identities in 305 organizations. The victims approved a device code sign-in, and a script used the resulting token to register a device in their tenant [1].

A registered device gets its own long-lived token. The usual response, a password reset and a session revocation, leaves the device in place. Exaforce describes a case where sessions were revoked about 7 minutes after the registration. Around 6 hours later the device signed in with its own credentials and got new tokens [2].

Both reports give the same order: delete the device first (Exaforce adds its Windows Hello for Business key), then revoke sessions and reset the password. This tool checks the logs for that order.

## What it does

It links four kinds of records per user: device code sign-ins, device registrations, Windows Hello for Business keys, and the clean-up actions.

| Signal | Strength |
|---|---|
| registered within 30 minutes after a device code sign-in | strong |
| default device name of ROADtools or GraphSpy (`MH-` plus 16 hex characters, `GraphSpy...`) | strong |
| registered by a script, such as `python-requests` | strong |
| default OS build of those tools | weak |
| same device name registered by different users | weak |

| Status | Meaning | Severity |
|---|---|---|
| `false-eviction` | sessions or password were reset, but the device was not deleted | critical |
| `open` | nothing was done | high |
| `incomplete` | device deleted, but a key is left or sessions were not revoked afterwards | high |
| `evicted` | device and keys deleted, then sessions revoked | info |

A registration with only weak signals is rated medium until it is evicted.

## Install

Python 3.10 or newer. No dependencies, no network access.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/003-entra-eviction-check
python3 entra_eviction_check.py --help
```

## Usage

```bash
python3 entra_eviction_check.py tests/fixtures/audit.json tests/fixtures/signins.json
```

```text
CRITICAL false-eviction GraphSpy-Device  ana@example.com  registered 2026-11-10T09:00:20Z
         why:  registered 15s after a device code sign-in (Microsoft Authentication Broker, 203.0.113.10)
         why:  default device name of an attack tool
         why:  default OS build of an attack tool
         note: sessions or password reset at 2026-11-10T09:10:00Z, but no device deletion in the logs
         note: device signed in 1 time(s) after that reset, last at 2026-11-10T15:30:00Z
         todo: delete the device object; delete 1 Windows Hello for Business key(s); then revoke the user's sessions
HIGH     open           MH-00AA11BB22CC33DD  cam@example.com  registered 2026-11-11T11:00:00Z
         why:  default device name of an attack tool
         why:  registered by a script (python-requests/2.32.5)
         why:  same device name registered by another user
         todo: delete the device object; then revoke the user's sessions
INFO     evicted        MH-00AA11BB22CC33DD  ben@example.com  registered 2026-11-11T10:00:00Z
         why:  default device name of an attack tool
         why:  registered by a script (python-requests/2.32.5)
         why:  same device name registered by another user
4 registration(s), 3 suspicious, 2 need action
```

**Input.** JSON or JSON Lines, in any mix of files:

- Microsoft Graph `auditLogs/directoryAudits` and `auditLogs/signIns` responses. Take sign-ins from the **beta** endpoint: v1.0 does not return `authenticationProtocol` [3], so device code sign-ins cannot be recognised. Include non-interactive sign-ins to see later use of the device.
- Azure Monitor diagnostic records (`AuditLogs`, `SignInLogs`, `NonInteractiveUserSignInLogs`).

The tool warns when an export is cut off, has no sign-ins or comes from v1.0. Add `--strict` to turn these warnings into exit code 2.

Other options: `--json`, `--window 60`, `--fail-on high`, `--name-pattern '^DESKTOP-[A-Z0-9]{6}$'`.

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` error. Input without any audit record is an error, not a clean result.

## CI usage

Run it as a scheduled job. Both examples expect the script under `tools/` and an earlier step of yours that writes the exports to `logs/`. Logs and findings contain personal data, so keep the project private.

**GitLab CI:**

```yaml
entra-eviction-check:
  stage: test
  image: python:3.13-alpine
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
  script:
    - python3 tools/entra_eviction_check.py --strict logs/audit.json logs/signins.json
```

**GitHub Actions:**

```yaml
name: entra-eviction-check
on:
  schedule:
    - cron: "17 5 * * *"
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      # Add your own step here that exports the logs to logs/
      - run: python3 tools/entra_eviction_check.py --strict logs/audit.json logs/signins.json
```

## Limitations

- The fixtures are synthetic. They follow Microsoft's documentation and the public reports, and the tool has not been tested on a live tenant. Field details, such as where the OS version and user agent appear, may differ.
- It only knows what is in the export. A device registered before the first record is invisible, and a deletion after the last record is reported as missing. Check the device in Entra ID before you act.
- A disabled device is reported as still present, because only deletion is tracked.
- Names, scripts and builds are easy for an attacker to change. The link to a device code sign-in is the sturdier signal, but it needs complete sign-in logs.
- Windows Hello keys are counted per user, not matched one by one.
- Administrators who register devices with scripts or device codes will show up.
- `evicted` covers the device, its key and the sessions. It does not cover inbox rules, app consents or added MFA methods.

## Related work

Exaforce publishes KQL queries for this campaign [2], and Elastic has [detection rules for Entra device registrations](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/integrations/azure/persistence_entra_id_suspicious_cloud_device_registration). Those detect the registration. This tool works on exported files without a SIEM and adds the check of the clean-up.

To prevent the attack, block device code flow in Conditional Access where you do not need it, and require MFA to register devices [1][2].

## Tests

```bash
python3 -m pytest -q
```

`tests/make_fixtures.py` regenerates the fixtures.

## References

1. Huntress, [M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations](https://www.huntress.com/blog/device-code-phishing-m365-registrations)
2. Exaforce, [Device code phishing: 1,046 emails from one hijacked mailbox](https://www.exaforce.com/threat-intelligence/device-code-phishing-rogue-entra-id-device-registration)
3. Microsoft, [signIn resource type, v1.0](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0)
4. Microsoft, [Microsoft Entra audit log categories and activities](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
