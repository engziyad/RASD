# Kubernetes Command Run Inside a Pod Through the API

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1609](https://attack.mitre.org/techniques/T1609/) Container Administration Command (execution) |
| **Severity** | `medium` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 60/100 |
| **Tests** | 6 true positive · 11 true negative · 12 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 0 variants |
| **Behaviour proof** | 4 of 7 variants proven for every event · no known gap · 3 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1609-kubernetes-command-run-inside-a-pod-through-the-api)) |
| **Parity** | KQL and SPL identical to the rule on 154 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | no public dataset records it yet · [why](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1609_kubernetes_pod_exec.kql) · [SPL](../../../queries/spl/T1609_kubernetes_pod_exec.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [k8s_pod_exec](../../../red/linux/k8s_pod_exec/) · DFIR: [container_execution](../../../dfir/playbooks/container_execution.md) · purple: [T1609_kubernetes_pod_exec](../../../purple/scenarios/T1609_kubernetes_pod_exec.md) |
<!-- rasd:facts:end -->

## Why this rule exists
A running pod is where a workload's tokens, mounted Secrets and network reach are. Whoever holds a credential with
the right to exec into pods (a stolen kubeconfig, or the service account token of a compromised pod) runs a shell
there with one request to the API server, without pushing an image or scheduling anything new. kubectl exec, attach
and debug are also how administrators troubleshoot, so the question for the analyst is who, into which pod, and what.

## Telemetry required
The API server's audit log with pods at level Metadata or above and the ResponseStarted stage kept (Splunk's
`kube:apiserver:audit`, Microsoft Sentinel's `AKSAudit` for AKS, the Elastic Kubernetes integration's
`logs-kubernetes.audit_logs-*`). On a managed cluster the audit log has to be exported.

## How the detection works
Selects the record of an exec or attach stream (`pods/exec`, `pods/attach`) written at `ResponseStarted`, once the
server opened the stream, whatever its verb: `get` from kubectl 1.31 and later over WebSocket, `create` over SPDY. And
the record of an ephemeral container added with `kubectl debug` (`pods/ephemeralcontainers`, `patch` or `update`,
written once at `ResponseComplete`); the kubelet's constant patches of a pod's `status` are another subresource. Any record whose `responseStatus` carries `Failure` is left out: on Kubernetes v1.37 a refused
exec is written at `ResponseStarted` too, with code 403, and kubectl retries it over SPDY, so a refusal is written
twice. Reading only `ResponseStarted` for streams gives one alert per command, when it starts: the same exec is also
written at `RequestReceived` and again at `ResponseComplete` when the stream closes.

A rule that reads `verb: create` alone, the SPDY form, misses every exec sent by kubectl 1.31 or later: the lab's
kubectl v1.37 exec over WebSocket is written as `get`.

## Evasion & coverage gaps
- Commands run through the kubelet API on a node (port 10250, `/exec` and `/run`), as TeamTNT ran Hildegard, never
  reach the API server's audit log.
- Commands run with the container runtime on a node (`crictl exec`, `docker exec`) or over SSH to a node.
- A new pod created to run a command, or a workload's image or command changed, is deploying a container, not running a
  command in one.
- An audit policy that omits the `ResponseStarted` stage leaves exec and attach unread (debug containers are still read).

## False positives & tuning
Administrators debugging workloads, and tools that run commands in pods through the API by design (backup hooks, test
runners, `kubectl cp`, which runs `tar` through exec). Allow such a tool in the SIEM by identity, namespace and command
together, with its change record; never by service account name in the rule.

## Offensive validation
`red/linux/k8s_pod_exec` creates a namespace named after the run marker with a pod and two service accounts in a lab
cluster, runs `id` in the pod as the cluster admin over WebSocket and over SPDY and with a service account's token, has
a token without the right refused, and adds a debug container, then deletes the namespace. The CI job
`kubernetes-live` runs it on a throwaway kind cluster with audit logging on and replays the audit log through every rule.

## Test locally
```bash
rasd test --filter T1609
rasd parity --filter T1609 -v
rasd certify --filter T1609
```
