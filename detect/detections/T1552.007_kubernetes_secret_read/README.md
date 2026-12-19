# Kubernetes Secret Read Through the API Outside the Control Plane

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1552.007](https://attack.mitre.org/techniques/T1552/007/) Unsecured Credentials: Container API (credential-access) |
| **Severity** | `medium` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 60/100 |
| **Tests** | 6 true positive · 10 true negative · 14 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 0 variants |
| **Behaviour proof** | 2 of 6 variants proven for every event · 1 known gap, each with an engine-confirmed event · 3 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1552007-kubernetes-secret-read-through-the-api-outside-the-control-plane)) |
| **Parity** | KQL and SPL identical to the rule on 150 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | fires on 1 of 1 public recordings of its behaviour · 1 alert · 0 labelled false positives · [evidence](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1552.007_kubernetes_secret_read.kql) · [SPL](../../../queries/spl/T1552.007_kubernetes_secret_read.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [k8s_secret_read](../../../red/linux/k8s_secret_read/) · DFIR: [container_credential_access](../../../dfir/playbooks/container_credential_access.md) · purple: [T1552.007_kubernetes_secret_read](../../../purple/scenarios/T1552.007_kubernetes_secret_read.md) |
<!-- rasd:facts:end -->

## Why this rule exists
Secrets are where a cluster keeps what an intruder wants next: service account tokens, registry credentials, TLS keys
and application passwords. Whoever holds a token with the right to read them (a stolen kubeconfig, or the service
account token every pod gets mounted) needs one request to the API server. The kubelets and the controllers read
Secrets all day; a person or a workload reading them is the event worth a look.

## Telemetry required
The API server's audit log with secrets at level Metadata or above (Splunk's `kube:apiserver:audit`, Microsoft
Sentinel's `AKSAudit` for AKS, the Elastic Kubernetes integration's `logs-kubernetes.audit_logs-*`). On a managed
cluster the audit log has to be exported (AKS diagnostic setting kube-audit, EKS control plane logging audit).

## How the detection works
Selects the audit record of a `get`, `list` or `watch` on `secrets` written at `ResponseStarted` or
`ResponseComplete` whose `responseStatus` carries no `Failure` status: a read the server answered. The kubelets
(`system:node:*`), the controller manager and the controllers' service accounts in `kube-system` are left out, each
compared in exact case, because Kubernetes identities are case-sensitive: `System:Node:x` is not a kubelet. So is the
API server's own loopback client (`system:apiserver`), which watches every Secret of the cluster and renews the watch
every few minutes: on the lab's Kubernetes v1.37 cluster it raised the rule once per renewal before it was left out.

## Evasion & coverage gaps
- A token taken from a controller's service account in `kube-system` reads under the names the rule leaves out.
- A Secret read from inside a pod that mounts it (`kubectl exec`, or a pod created to mount it), from etcd, or through
  the kubelet API on port 10250 never makes a secrets request to the API server.
- An audit policy that writes secrets at level `None`, or a managed cluster whose audit log is not exported, leaves
  nothing to read.

## False positives & tuning
Administrators reading Secrets with kubectl during a deployment or an incident, and operators or pipelines outside
`kube-system` that manage Secrets (cert-manager, external-secrets, Argo CD, Flux). Allow such an operator in the SIEM
by service account and namespace together, with its change record; never by service account name in the rule.

## Offensive validation
`red/linux/k8s_secret_read` creates a namespace, a Secret and a service account named after the run marker in a lab
cluster, reads the Secret as the cluster admin and lists the namespace's Secrets with the service account's token,
then deletes the namespace. The CI job `kubernetes-live` runs it on a throwaway kind cluster with audit logging on and
replays the audit log through the rule. Public data: Splunk's attack_data holds an EKS audit record of a Secret read
by the cluster admin, which fires the rule, and eight other EKS audit recordings it stays quiet on.

## Test locally
```bash
rasd test --filter T1552.007
rasd parity --filter T1552.007 -v
rasd certify --filter T1552.007
```
