# 014 mt-exposure-check

Finds Movable Type installs that are still open to the December 2026 `mt-wizard.cgi` and Data API attacks, and traces those requests in web server access logs.

## The gap

On 1 December 2026 Six Apart and JPCERT/CC disclosed **CVE-2026-125615**, an unauthenticated OS command injection in `mt-wizard.cgi`, the Movable Type install script. Six Apart said attacks had been observed. The file ships with every release since 3.3, nothing needs it after installation, and JPCERT's workaround is simply "Delete mt-wizard.cgi." Six Apart recommends deleting it outright rather than only removing the execute bit. Every Movable Type branch before 8.8 is out of support and gets no fix, so for those sites deleting the file is the only protection.

On 22 December a second set of releases (9.3.3, 9.0.13, 8.8.9) fixed four more unauthenticated flaws affecting every version since 5.1. They include **CVE-2026-144980** (hidden data read through Data API listing endpoints) and **CVE-2026-139968** (Perl code execution through the Listing Framework), and attacks were observed for both. The interim advice is to disable the Data API and restrict `mt.cgi` and `mt-data-api.cgi`. CVE-2026-125615 and CVE-2026-144980 were added to CISA's KEV catalog on 23 December.

Upgrading does not tell you whether a leftover `mt-wizard.cgi` copy is still sitting in some other web root, or whether someone already used it. The vendor's guidance on evidence is "check access logs for suspicious requests to mt-wizard.cgi", because after installation there should be no calls to that file at all. This tool does both checks on many hosts and logs at once, and it fails a CI or cron job when it finds something.

## What it does

`scan <dir>...` walks web roots, finds Movable Type application directories (`mt.cgi` / `lib/MT.pm`) and reports:

| Rule | Severity | Meaning |
|---|---|---|
| `wizard-present` | critical | `mt-wizard.cgi` is on disk, executable or not |
| `version-below-wizard-fix` | high | below 9.3.2 / 9.0.12 / 8.8.8 (CVE-2026-125615) |
| `version-below-dec22-fix` | high | below 9.3.3 / 9.0.13 / 8.8.9 (December 22 fixes) |
| `version-unsupported` | high | branch 3.3 to 8.4 with no fix at all |
| `oct-script-executable` | medium | `mt-upgrade.cgi`, `mt-search.cgi` or `mt-ftsearch.cgi` still executable (October 2026 advisory) |
| `data-api-enabled` | low | `mt-data-api.cgi` is executable; restrict it if unused |
| `version-unknown` | info | version not readable from `lib/MT.pm` |

`logs <file>...` reads common/combined access logs (plain or `.gz`) and reports:

| Rule | Severity | Meaning |
|---|---|---|
| `wizard-request` | critical / high / low | POST to `mt-wizard.cgi` that was answered (2xx/3xx/5xx), GET that was answered, or a 403/404 probe |
| `oct-script-request` | medium | a successful request to one of the October setup scripts |
| `data-api-client` | low | per-IP count of `mt-data-api.cgi` requests, to compare against known clients |

URL-encoded paths and `PATH_INFO` (`mt-data-api.cgi/v6/sites/1/entries`) are handled. `--allow-ip` drops your own admin hosts. The tool is read-only: it never deletes, changes permissions or sends requests.

## Install

Python 3.9+ standard library only.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/014-mt-exposure-check
python3 mt_exposure_check.py --help
```

## Usage

```bash
# Web roots
python3 mt_exposure_check.py scan /var/www /srv /home

# Access logs, including rotated ones, ignoring an admin host
python3 mt_exposure_check.py logs /var/log/apache2/access.log* --allow-ip 10.0.0.5

# JSON for a SIEM or ticket, fail only on high and above
python3 mt_exposure_check.py --json --fail-on high scan /var/www
```

Sample output from a synthetic install (9.3.2, wizard left behind):

```text
[CRITICAL] wizard-present           www/cgi-bin/mt/mt-wizard.cgi
           mt-wizard.cgi is still on disk (CVE-2026-125615, exploited); delete it, do not only remove the execute bit
[HIGH    ] version-below-dec22-fix  www/cgi-bin/mt/lib/MT.pm
           Movable Type 9.3.2 fixes CVE-2026-125615 but is below 9.3.3 (CVE-2026-144980, CVE-2026-139968 and two more)
[MEDIUM  ] oct-script-executable    www/cgi-bin/mt/mt-search.cgi
           mt-search.cgi is present and executable; the October 2026 advisory said to delete it or remove its execute permission
[LOW     ] data-api-enabled         www/cgi-bin/mt/mt-data-api.cgi
           mt-data-api.cgi is executable; if the site does not use the Data API, disable it or restrict access until on 9.3.3 / 9.0.13 / 8.8.9
4 finding(s); installs=1
```

Sample output from `tests/fixtures/access.log`:

```text
[CRITICAL] wizard-request           tests/fixtures/access.log:2
           request to mt-wizard.cgi answered 200; there should be no calls to this file after installation
[HIGH    ] wizard-request           tests/fixtures/access.log:1
           request to mt-wizard.cgi answered 200; there should be no calls to this file after installation
[HIGH    ] wizard-request           tests/fixtures/access.log:7
           request to mt-wizard.cgi answered 200; there should be no calls to this file after installation
[MEDIUM  ] oct-script-request       tests/fixtures/access.log:4
           mt-upgrade.cgi answered 200
[LOW     ] wizard-request           tests/fixtures/access.log:3
           request to mt-wizard.cgi answered 404; there should be no calls to this file after installation
[LOW     ] data-api-client          tests/fixtures/access.log:5
           192.0.2.10 sent 2 request(s) to mt-data-api.cgi; confirm it is a known client
6 finding(s); lines=9, parsed=8
```

Exit codes: `0` no findings at or above `--fail-on` (default `medium`), `1` findings, `2` usage or file error.

## CI usage

Scan a site repository or a deployment artifact before it ships.

GitLab CI:

```yaml
mt-exposure-check:
  stage: test
  image: python:3.13-slim
  script:
    - git clone --depth 1 https://github.com/A-m-anuel/daily-security-tools /tmp/dst
    - python3 /tmp/dst/tools/014-mt-exposure-check/mt_exposure_check.py --json scan public/ | tee mt-exposure.json
  artifacts:
    when: always
    paths: [mt-exposure.json]
```

GitHub Actions:

```yaml
- uses: actions/checkout@v4
- run: |
    git clone --depth 1 https://github.com/A-m-anuel/daily-security-tools /tmp/dst
    python3 /tmp/dst/tools/014-mt-exposure-check/mt_exposure_check.py scan public/
```

On servers, run `scan` and `logs` from cron and alert on exit code 1.

## Limitations

- Version checks cover Movable Type and Advanced (9.3, 9.0, 8.8 branches). Movable Type Premium and PowerCMS use their own version numbers and are not judged; the file checks still apply to them.
- The version is read from `lib/MT.pm` (`$VERSION_ID`, `$PRODUCT_VERSION` or `$VERSION`). A customised or stripped file gives `version-unknown`.
- Movable Type Cloud is patched by the vendor and is out of scope.
- No public exploit request pattern has been published, so log findings are based on which script was called and how the server answered, not on payload signatures. A blocked file returns 403/404 and is only reported as `low`.
- Only common/combined log format is parsed. Other formats are counted in `lines` but not `parsed`; compare the two.
- A clean result is not proof that a host was not compromised. If `mt-wizard.cgi` was reachable, follow the vendor steps: look for files the web server user wrote, its crontab and outbound connections, and rotate the database credentials in `mt-config.cgi`.

## References

- JPCERT/CC, [Alert Regarding OS Command Injection Vulnerability (CVE-2026-125615) in Movable Type](https://www.jpcert.or.jp/english/at/2026/at260036.html)
- HOL, [Movable Type servers are being opened up by a setup file admins were meant to delete (CVE-2026-125615)](https://hol.org/blog/cve-2026-125615-movable-type-rce)
- Japan Cyber Watch, [Movable Type flaw already under attack](https://japancyberwatch.com/articles/movable-type-mt-wizard-flaw-exploited-cve-2026-125615) (covers the 22 December releases)
- HackerStorm, [Weekly CISA KEV Updates: 27 December 2026](https://www.hackerstorm.com/articles/our-blog/government-regulatory-alerts/weekly-cisa-kev-updates-december-2026-week-4)
