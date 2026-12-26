# capz-identity-audit

Audits Cluster API Provider Azure (CAPZ) management clusters for the four identity flaws published on 18 December 2026. It reads exported `AzureClusterIdentity` objects, the clusters that reference them, RBAC and the controller Deployment, and reports which identities already use a route that leaks Azure credentials, whether the controller is patched, and who can write identities.

## The gap

CAPZ turns an `AzureClusterIdentity` into Azure credentials for workload clusters, often for many tenants from one management cluster. Four advisories went public on 18 December 2026 [1][3]. Each lets a user who can write an identity, or a cluster that references one, reach credentials that belong to someone else:

| CVE | Field | What goes wrong | Source |
|---|---|---|---|
| CVE-2026-153059 | `spec.certPath` | Arbitrary file read from the controller pod; the contents are copied into a Secret in the tenant namespace. CVSS 9.6 | [1] |
| CVE-2026-153060 | `spec.clientSecret` | The Secret's namespace is not checked against the identity's namespace, so CAPZ uses another namespace's credentials. CVSS 9.9 | [4] |
| CVE-2026-153061 | `spec.userAssignedIdentityCredentialsPath` | The path is not restricted, and the credential cache ignores it, so identities reuse the first cached credential. CVSS 8.5 | [2] |
| CVE-2026-150035 | `spec.allowedNamespaces` | Only the AzureCluster and AzureManagedControlPlane controllers enforced it; other controllers skipped it | [3] |

All four are fixed in v1.26.3, v1.27.2 and v1.28.2 [1][2][4]. No exploitation was known as of 25 December [1][4].

Upgrading fixes the code but answers none of the follow-up questions. An identity that already points `certPath` at the controller's service account token, or a `clientSecret` that already borrows another team's Secret, has been leaking until the upgrade, and the fixed controller may simply start refusing it. The advisories' interim mitigations are configuration checks: restrict who may write identities, check every identity for a `certPath`, mount at most one managed identity credentials file per controller, and note that "Allowlisting directories does not stop users who can write an AzureClusterIdentity" [1][2]. One write-up of the advisories also says "Setting allowedNamespaces correctly does not, on its own, close the second hole" [3]. There is no built-in report for any of this. `kubectl get` shows the fields, but not which combinations matter or which tenant can reach which credential.

## What it does

It parses YAML or JSON (`kubectl get ... -o yaml`, single objects, multi-document files and `List` objects) with PyYAML's safe loader. It never talks to a cluster or to Azure.

| Rule | Meaning | Severity |
|---|---|---|
| `vulnerable-controller` | The `cluster-api-azure-controller` image is older than v1.26.3 / v1.27.2 / v1.28.2 on its line, or on a line before 1.26 that gets no fix | high |
| `cert-path` | An identity sets `spec.certPath` (CVE-2026-153059) | high, low once a patched controller is known |
| `cross-namespace-secret` | `spec.clientSecret.namespace` differs from the identity's namespace (CVE-2026-153060) | high / low |
| `credentials-path` | An identity sets `userAssignedIdentityCredentialsPath` (CVE-2026-153061) | high / low |
| `shared-credentials-mount` | More than one distinct credentials file is in use; the advisory says to mount at most one per controller manager | medium |
| `namespace-not-allowed` | An object's `identityRef` points to an identity whose `allowedNamespaces` does not admit the object's namespace (CVE-2026-150035). Medium for AzureCluster / AzureManagedControlPlane, which already enforced it, high for other kinds | high / medium / low |
| `all-namespaces` | `allowedNamespaces: {}`, which lets clusters in every namespace use the identity [5] | medium |
| `identity-writers` | A Role or ClusterRole grants `create`/`update`/`patch` on `azureclusteridentities` (wildcards included), with the subjects bound to it | medium |
| `selector-unchecked` | An identity admits namespaces by label selector and the Namespace objects were not supplied | info |
| `identity-not-found` | An `identityRef` names an identity that is not in the input | info |
| `deprecated-type` | `ManualServicePrincipal`, which now behaves as `ServicePrincipal` [6] | info |
| `parse-error` | A file is not valid YAML/JSON | low |

`allowedNamespaces` follows the CAPZ documentation: omitted means no namespace is allowed, `{}` means all, and `list` takes precedence over `selector` [5]. Selectors are evaluated for `matchLabels` against supplied Namespace objects.

The controller version comes from the Deployment in the input or from `--capz-version`. While it is unknown, CVE findings stay high.

## Install

Python 3.10 or newer and PyYAML.

```bash
git clone https://github.com/A-m-anuel/daily-security-tools
cd daily-security-tools/tools/011-capz-identity-audit
python3 -m pip install -r requirements.txt
python3 capz_identity_audit.py --help
```

## Usage

Export from the management cluster (read-only access is enough), then audit the folder:

```bash
mkdir capz-export && cd capz-export
kubectl get azureclusteridentities -A -o yaml > identities.yaml
kubectl get azureclusters,azuremanagedcontrolplanes,azuremachinepools -A -o yaml > clusters.yaml
kubectl get namespaces -o yaml > namespaces.yaml
kubectl get roles,clusterroles,rolebindings,clusterrolebindings -A -o yaml > rbac.yaml
kubectl get deploy -n capz-system -o yaml > controller.yaml
cd .. && python3 capz_identity_audit.py capz-export

# JSON, fail only on high, controller version given by hand, accept a known admin role
python3 capz_identity_audit.py capz-export --json --fail-on high \
  --capz-version 1.28.2 --allow-role platform-admins
```

No Secret contents are needed or read. Against the synthetic fixtures:

```text
$ cd tests/fixtures && python3 ../../capz_identity_audit.py vulnerable
Scanned 4 file(s), 5 AzureClusterIdentity object(s), controller v1.27.1.
HIGH   cert-path                AzureClusterIdentity team-b/tenant-cert (vulnerable/identities.yaml)
       spec.certPath '/var/run/secrets/kubernetes.io/serviceaccount/token' makes the controller read a file from its own pod and copy it into a Secret (CVE-2026-153059). Prefer a certificate Secret via spec.clientSecret; controller v1.27.1 is vulnerable
HIGH   credentials-path         AzureClusterIdentity capz-system/fpa-one (vulnerable/identities.yaml)
       type UserAssignedIdentityCredential reads credentials file '/etc/capz/identity-credentials/one.json'; on an unpatched controller any identity can reuse another's cached credential (CVE-2026-153061); controller v1.27.1 is vulnerable
HIGH   credentials-path         AzureClusterIdentity capz-system/fpa-two (vulnerable/identities.yaml)
       type UserAssignedIdentityCredential reads credentials file '/etc/capz/identity-credentials/two.json'; on an unpatched controller any identity can reuse another's cached credential (CVE-2026-153061); controller v1.27.1 is vulnerable
HIGH   cross-namespace-secret   AzureClusterIdentity team-b/borrowed-secret (vulnerable/identities.yaml)
       spec.clientSecret reads Secret capz-system/platform-sp-secret from outside the identity's namespace 'team-b' (CVE-2026-153060). allowedNamespaces does not close this; controller v1.27.1 is vulnerable
HIGH   vulnerable-controller    Deployment capz-system/capz-controller-manager (vulnerable/capz-controller.yaml)
       image registry.k8s.io/cluster-api-azure/cluster-api-azure-controller:v1.27.1 is affected by CVE-2026-150035, -153059, -153060 and -153061; upgrade to v1.27.2 or later
MEDIUM all-namespaces           AzureClusterIdentity capz-system/fpa-two (vulnerable/identities.yaml)
       allowedNamespaces: {} lets clusters in every namespace use this identity; list the tenant namespaces instead
MEDIUM identity-writers         ClusterRole tenant-infra-editor (vulnerable/rbac.yaml)
       grants create/update on azureclusteridentities (bound to Group:tenant-developers). The advisories' interim fix is to let only cluster admins write identities
MEDIUM namespace-not-allowed    AzureCluster team-b/b-cluster (vulnerable/clusters.yaml)
       uses identity capz-system/platform-sp, whose allowedNamespaces does not admit namespace 'team-b'. The AzureCluster controller refuses this, but other CAPZ controllers did not check allowedNamespaces before the fix (CVE-2026-150035), and the reference shows an attempt; controller v1.27.1 is vulnerable
MEDIUM shared-credentials-mount AzureClusterIdentity capz-system/fpa-one (vulnerable/identities.yaml)
       2 different managed identity credential files are in use (AzureClusterIdentity capz-system/fpa-one, AzureClusterIdentity capz-system/fpa-two). The advisory says to mount at most one per controller manager; allow-listing directories does not stop a user who can write identities
INFO   identity-not-found       AzureCluster team-c/c-cluster (vulnerable/clusters.yaml)
       identityRef capz-system/missing-identity is not in the input; export all AzureClusterIdentity objects
Summary: 5 high, 4 medium, 0 low, 1 info
$ echo $?
1
```

The safe fixture (patched v1.28.2 controller, a WorkloadIdentity with a namespace list, a ServicePrincipal whose Secret is in its own namespace and whose selector matches the cluster's namespace, read-only RBAC) exits 0 with no findings.

JSON (`--json`) adds the controller version and whether it is patched:

```json
{
  "scanned": 1,
  "controller": "controller v1.27.2 (from --capz-version)",
  "patched": true,
  "findings": [
    {
      "severity": "low",
      "rule": "cert-path",
      "path": "vulnerable/identities.yaml",
      "object": "AzureClusterIdentity team-b/tenant-cert",
      "message": "spec.certPath '/var/run/secrets/kubernetes.io/serviceaccount/token' makes the controller read a file ... is patched, but review who set this and rotate what it could reach"
    }
  ]
}
```

Exit codes: `0` nothing at or above `--fail-on` (default `medium`), `1` findings, `2` a path does not exist or `--capz-version` is not `X.Y.Z`.

## Fixing what it finds

From the advisories as reported [1][2][3]:

- Upgrade to v1.26.3, v1.27.2 or v1.28.2 on your line.
- Move certificates from `certPath` to a Secret referenced by `spec.clientSecret`. If you must keep `certPath`, mount the certificate and set `--identity-cert-path-allowed-dirs` to its directory. A disallowed path can make CAPZ delete the existing `-aso-secret` during reconciliation, so plan the change [1].
- Keep each identity's `clientSecret` in its own namespace, and list tenant namespaces explicitly in `allowedNamespaces`.
- Mount at most one managed identity credentials file per controller manager.
- Let only cluster admins create or update `AzureClusterIdentity`. A ValidatingAdmissionPolicy that rejects a non-empty `certPath` is the interim fix suggested for CVE-2026-153059 [1].
- If a finding shows misuse: inspect the objects and tenant Secrets, restart the controller manager, rotate the exposed credentials and check Azure activity logs for the CAPZ identities [1][3].

## CI usage

GitLab CI, for a GitOps repository that holds the management cluster's manifests:

```yaml
capz-identity-audit:
  stage: test
  image: python:3.13-slim
  script:
    - pip install -r tools/011-capz-identity-audit/requirements.txt
    - python tools/011-capz-identity-audit/capz_identity_audit.py clusters/management --fail-on high
    - python tools/011-capz-identity-audit/capz_identity_audit.py clusters/management --json > capz-identity-audit.json || true
  artifacts:
    when: always
    paths: [capz-identity-audit.json]
  rules:
    - changes: ["clusters/management/**/*"]
```

Against a live cluster, run the `kubectl get` exports above in a scheduled job with a read-only service account, then the same command.

GitHub Actions:

```yaml
on:
  pull_request:
    paths: ["clusters/management/**"]
permissions:
  contents: read
jobs:
  capz-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - run: pip install pyyaml
      - run: python tools/011-capz-identity-audit/capz_identity_audit.py clusters/management --fail-on high
```

## Limitations

- It audits what you export. Identities, clusters or bindings left out of the input are not checked; missing identities show as `identity-not-found`.
- RBAC is checked per role. Aggregated ClusterRoles, impersonation and `escalate`/`bind` paths are not followed, and roles named `cluster-admin` or `capz-manager-role` are skipped (add others with `--allow-role`).
- Label selectors are evaluated only for `matchLabels`; `matchExpressions` shows as `selector-unchecked`.
- It does not read controller flags or volume mounts, so it cannot tell which credentials files are actually mounted. `shared-credentials-mount` counts distinct paths in identities instead.
- Versions from v1.29.0 on are treated as fixed. Secondary reports say v1.29.0 carries the fixes, but its release was not confirmed at the time of writing [3].
- The CVE details come from secondary write-ups of the GitHub advisories [1][2][3][4], which this tool's author could not open directly. Check the advisories in the CAPZ repository before acting on edge cases.

## Tests

```bash
python3 -m pytest -q
```

20 tests over synthetic exports (`tests/fixtures`) and inline YAML/JSON. No test uses the network. All IDs, names and paths in the fixtures are made up.

## References

1. Forethreat, "Kubernetes patches critical Cluster API Provider Azure file-read flaw CVE-2026-153059", 20 December 2026 (updated 21 December). https://forethreat.com/news/kubernetes-capz-cve-2026-153059-arbitrary-file-read-privilege-escalation/
2. cve.now, CVE-2026-153061, cluster-api-provider-azure identity impersonation via AzureClusterIdentity path. https://cve.now/CVE-2026-153061
3. Shattered, "CAPZ Vulnerability: 4 Flaws, 2 Rated CVSS 9.9", December 2026. https://shattered.io/capz-azureclusteridentity-four-flaws-two-cvss-9-9-dec-26/
4. OffSeq Radar, CVE-2026-153060, authorization bypass through user-controlled key in cluster-api-provider-azure. https://radar.offseq.com/threat/cve-2026-153060-cwe-639-authorization-bypass-through-user-controlled-key-in-kubernetes-cluster-api-a4929a73afd78885
5. CAPZ book, "Multi-tenancy". https://capz.sigs.k8s.io/topics/multitenancy
6. CAPZ book, "Supported Identity methods". https://capz.sigs.k8s.io/topics/identities
