# Daily Security Tools

Small, focused defensive security tools, one per day. Each one targets a current security gap, runs from the command line, ships with tests and can be used as a CI gate.

| No. | Tool | Gap addressed | Category | Date |
|---|---|---|---|---|
| 001 | [ci-log-decode](tools/001-ci-log-decode/) | Log masking misses secrets that are printed in encoded form | CI/CD and secrets | 2026-12-15 |
| 002 | [hidden-agent-text](tools/002-hidden-agent-text/) | Pages and files can carry instructions that only AI agents see | AI agent security | 2026-12-15 |
| 003 | [entra-eviction-check](tools/003-entra-eviction-check/) | Rogue Entra ID devices stay signed in after sessions are revoked | Identity and OAuth | 2026-12-16 |
| 004 | [gc-token-trace](tools/004-gc-token-trace/) | Patching the Kubernetes garbage collector flaw does not show whether its token was already stolen | Kubernetes and detection | 2026-12-17 |

## Usage

Every tool lives in its own folder with a README. Run its tests from that folder:

```bash
cd tools/001-ci-log-decode
python3 -m pytest -q
```

## License

[MIT](LICENSE)
