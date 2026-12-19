---
scenario: T1609_kubernetes_pod_exec
technique: T1609
detections: [T1609_kubernetes_pod_exec]
red_test: k8s_pod_exec
dfir_playbook: container_execution
---

# Purple Scenario: Commands Run Inside a Pod Through the API (T1609 Container Administration Command)

## Objective
Validate that a command run inside a running pod through the Kubernetes API is seen, whatever protocol the client
used and whoever sent it: kubectl exec over WebSocket (verb get) and over SPDY (verb create), by a person's credential
or a pod's service account token, and a debug container added with kubectl debug; a refused exec stays quiet.

## Red
Run `k8s_pod_exec`: create a namespace named after the marker with a pod and two service accounts, run `id` in the pod
as the cluster admin over WebSocket and over SPDY and with the first service account's token, have the second one
refused, add a debug container, then delete the namespace.

Test folder: [`red/linux/k8s_pod_exec`](../../red/linux/k8s_pod_exec/) · expected telemetry: [expected_telemetry.md](../../red/linux/k8s_pod_exec/expected_telemetry.md)

## Telemetry
- Kubernetes API server audit log - pods/exec at every stage (code 101 served, 403 refused), pods/ephemeralcontainers, the objects the run created and the namespace deletion

## Detect
- [`T1609_kubernetes_pod_exec`](../../detect/detections/T1609_kubernetes_pod_exec/) - rule, tests, mutation tests, KQL and SPL

Run the full gate for this detection:

```bash
rasd test --filter T1609 && rasd mutate --filter T1609 && rasd certify --filter T1609
```

## Respond
[DFIR playbook: container execution](../../dfir/playbooks/container_execution.md)

## Evidence
The CI job `kubernetes-live` runs the red test on a throwaway kind cluster with the API server's audit log on and
replays the log through every rule. A run on a kind cluster in a disposable workspace is kept in `purple/lab_runs`.
