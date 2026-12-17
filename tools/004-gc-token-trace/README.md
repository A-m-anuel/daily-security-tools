# gc-token-trace

Reads exported Kubernetes audit logs and finds out whether the garbage collector's token was stolen through CVE-2026-126533, and what was done with it afterwards.

## The gap

On 8 December 2026, Kubernetes published CVE-2026-126533 (CVSS 8.8). A user who can create an object and controls a Pod, Service or Node can put a crafted name in the object's owner reference. The garbage collector then looks up that "owner" through a proxy subresource and may send its own service account token to the attacker. That token can read, change and delete any resource in the cluster, including Secrets in every namespace [1].

Upgrading to v1.37.4, v1.36.8 or v1.35.12 stops new theft. It does not tell you whether a token was taken before the upgrade. The advisory gives a `jq` filter for the proxy requests and asks you to review the following hour, because a token expires within one hour by default [1]. This tool does that review: it links the theft, the user who set up the target, and any use of the token from another address.

I found no reports of exploitation as of 17 December 2026.

## What it does

| Finding | Meaning | Severity |
|---|---|---|
| `gc-proxy-request` | the garbage collector called `pods/proxy`, `services/proxy` or `nodes/proxy`, which it does not do in normal operation [1] | critical, or high if the API server refused it |
| `token-use` | the garbage collector's identity was used from an address that is not a controller host | critical with writes or Secret reads, otherwise high |
| `crafted-owner` | an owner reference name contains `/` or `%`, or is `.` or `..`. Such a name never refers to a real object [1] | high |

Two details matter here:

- **A 403 does not mean the request was blocked.** For a proxied request the attacker's backend can choose the status code. The tool only reports "refused" when the API server's own reason and message are in the event.
- **Only the last entry in `sourceIPs` is compared.** The client can set all the others [2].

The tool also warns when the log has no garbage collector requests at all. In that case the audit policy or export filter probably drops them, and "no findings" proves nothing.

## Install

Python 3.10 or newer. No dependencies, no network access.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/004-gc-token-trace
python3 gc_token_trace.py --help
```

## Usage

```bash
python3 gc_token_trace.py tests/fixtures/audit_compromised.jsonl
```

```text
CRITICAL gc-proxy-request 2026-12-10T09:00:00Z  system:serviceaccount:kube-system:generic-garbage-collector -> services/proxy team-a/collector:80
         target written by dev@example.com at 2026-12-10T08:55:00Z
         the token may have been sent to this target
         1 write or Secret request(s) from its usual or an unjudged address in the next 60 min; review them
CRITICAL token-use        2026-12-10T09:05:00Z  system:serviceaccount:kube-system:generic-garbage-collector used from unexpected address 198.51.100.77
         3 request(s) until 2026-12-10T09:08:00Z: list secrets x1, get secrets x1, patch deployments x1
         2026-12-10T09:05:00Z list secrets
         2026-12-10T09:06:00Z get secrets payments/db
         2026-12-10T09:08:00Z patch deployments payments/api
HIGH     crafted-owner    2026-12-10T08:58:00Z  dev@example.com wrote configmaps team-a/notes
         owner reference name: SYNTHETIC%UNSAFE/NAME
         source address: 203.0.113.5
8 audit event(s), 2026-12-10T08:00:00Z to 2026-12-10T09:08:00Z
garbage collector seen from: 192.0.2.10, 198.51.100.77
3 finding(s)
```

**Controller addresses.** Pass them if you know them; this is the most reliable mode, and it also finds use of the token when the theft itself is not in the log:

```bash
python3 gc_token_trace.py --controller-ip 192.0.2.10 --controller-ip 192.0.2.11 audit.log audit.log.gz
```

Without `--controller-ip`, the tool learns the normal addresses from requests made before the first proxy request. If there are none, it warns instead of guessing.

**Objects.** Many audit policies do not log request bodies, so also check the objects that exist now. This export keeps only the fields the tool needs and leaves out the contents of Secrets:

```bash
for type in $(kubectl api-resources --verbs=list -o name); do
  kubectl get "$type" -A -o json --show-managed-fields
done | jq -c '.items[] | {kind, metadata: (.metadata | {name, namespace, creationTimestamp, ownerReferences,
  managedFields: [.managedFields[]? | {manager}]})}' > objects.jsonl
python3 gc_token_trace.py objects.jsonl
```

**Input.** JSON or JSON Lines, plain, `.gz` or `-` for stdin. Events may be wrapped in a list, in a `message` field (CloudWatch style), in `properties.log` (Azure Monitor style), or follow a timestamp on the same line.

Other options: `--json`, `--window 120`, `--fail-on high`, `--strict` (exit code 2 when there are warnings but no findings).

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` error. Input without any event or object is an error, not a clean result.

## CI usage

Run it as a scheduled job. Both examples expect the script under `tools/` and an earlier step of yours that writes the export to `logs/`. Audit logs are sensitive, so keep the project private.

**GitLab CI:**

```yaml
gc-token-trace:
  stage: test
  image: python:3.13-alpine
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
  script:
    - python3 tools/gc_token_trace.py --strict --controller-ip "$CONTROLLER_CIDR" logs/audit.jsonl
```

**GitHub Actions:**

```yaml
name: gc-token-trace
on:
  schedule:
    - cron: "23 4 * * *"
permissions:
  contents: read
jobs:
  trace:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      # Add your own step here that exports the audit log to logs/
      - run: python3 tools/gc_token_trace.py --strict --controller-ip "$CONTROLLER_CIDR" logs/audit.jsonl
        env:
          CONTROLLER_CIDR: ${{ vars.CONTROLLER_CIDR }}
```

## Limitations

- The fixtures are synthetic. They follow the advisory and the audit event reference. The tool has not been run on a live cluster or on real CloudWatch or Azure exports.
- It does not check your Kubernetes version. Managed providers may backport the fix, so use your provider's bulletin for that.
- It cannot see token use from a controller host, or from behind the same load balancer or NAT address. The proxy finding counts those requests so you can review them.
- Without `--controller-ip`, a normal failover to another control plane host after a proxy request looks like token use.
- If a token was already in use before the first proxy request in the log, its address becomes part of the learned baseline.
- `crafted-owner` names whoever wrote the object. With response bodies in the log, that can be a later, innocent writer. An attacker can also delete the object before you export it.
- "Target written by" is a lead, not proof, and appears only if that write is in the log.
- The related flaw from the same day, CVE-2026-124275 (CRD printer columns), is out of scope. Its advisory says there is no known reliable signature for exploitation [3].

## If you find something

Upgrade the control plane. Until then, the advisory has two ValidatingAdmissionPolicies, one for owner reference names and one that denies proxy requests by the garbage collector [1]. Treat every Secret the token could read as exposed, and check what the listed writes changed. The Kubernetes project asks for reports of exploitation at security@kubernetes.io [1].

## Tests

```bash
python3 -m pytest -q
```

`tests/make_fixtures.py` regenerates the fixtures.

## References

1. Kubernetes, [Security Advisory, CVE-2026-126533: crafted owner references can disclose the garbage collector's service account token](https://discuss.kubernetes.io/t/security-advisory-cve-2026-126533-crafted-owner-references-can-disclose-the-garbage-collectors-service-account-token/35805)
2. Kubernetes, [kube-apiserver Audit Configuration (v1)](https://v1-36.docs.kubernetes.io/docs/reference/config-api/apiserver-audit.v1/)
3. Kubernetes, [CVE-2026-124275: kube-apiserver remote code execution via data race](https://github.com/kubernetes/kubernetes/issues/144789)
4. Qovery, [Kubernetes CVE-2026-124275 and 126533: Patch and Harden](https://www.qovery.com/blog/kubernetes-cve-2026-124275-126533-patch-rotate-harden-eks-gke-aks)
