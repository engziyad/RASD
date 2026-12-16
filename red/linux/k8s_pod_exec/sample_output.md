# Sample output · Kubernetes commands run inside a pod through the API, over WebSocket, over SPDY and in a debug container

Expected output, not a capture from a real host. The run marker is random on every run.

## Console

```text
[T1609] Create a namespace named after the marker with a pod, run id in it as the admin over WebSocket and over SPDY and with a service account's token, have a token without the right refused, add a debug container, then delete the namespace
created namespace rasd-1a2b3c4d with a running pod, a service account that may exec into pods and one that may not
ran id in pod rasd-1a2b3c4d as the cluster admin over WebSocket
ran id in pod rasd-1a2b3c4d as the cluster admin over SPDY
ran id in pod rasd-1a2b3c4d with the service account's token
the service account without the right was refused
added an ephemeral debug container to pod rasd-1a2b3c4d
deleting namespace rasd-1a2b3c4d
[cleanup] verified: no namespace named rasd-1a2b3c4d
```

## Expected event → T1609_kubernetes_pod_exec

This is true positive *red: k8s_pod_exec emulation, id run in the pod by the cluster admin over WebSocket* in [`tests/true_positive.jsonl`](../../../detect/detections/T1609_kubernetes_pod_exec/tests/true_positive.jsonl): CI proves on every change that it matches the rule.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "auditID": "c5490fba-7e70-4038-bd43-9cff454ddb97",
  "stage": "ResponseStarted",
  "requestURI": "/api/v1/namespaces/rasd-1a2b3c4d/pods/rasd-1a2b3c4d/exec?command=id&container=rasd-1a2b3c4d&stderr=true&stdout=true",
  "verb": "get",
  "user": {
    "username": "kubernetes-admin",
    "groups": [
      "kubeadm:cluster-admins",
      "system:authenticated"
    ]
  },
  "sourceIPs": [
    "172.18.0.1"
  ],
  "userAgent": "kubectl/v1.37.0 (linux/amd64) kubernetes/f54c212",
  "objectRef": {
    "resource": "pods",
    "namespace": "rasd-1a2b3c4d",
    "name": "rasd-1a2b3c4d",
    "apiVersion": "v1",
    "subresource": "exec"
  },
  "responseStatus": {
    "metadata": {},
    "code": 101
  },
  "requestReceivedTimestamp": "2026-12-16T19:06:47.431605Z",
  "stageTimestamp": "2026-12-16T19:06:47.438326Z"
}
```

## Expected event → T1609_kubernetes_pod_exec

This is true positive *red: k8s_pod_exec emulation, id run in the pod by the cluster admin over SPDY* in [`tests/true_positive.jsonl`](../../../detect/detections/T1609_kubernetes_pod_exec/tests/true_positive.jsonl): CI proves on every change that it matches the rule.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "auditID": "b6908b23-0747-46cd-b916-ab89dcde10fa",
  "stage": "ResponseStarted",
  "requestURI": "/api/v1/namespaces/rasd-1a2b3c4d/pods/rasd-1a2b3c4d/exec?command=id&container=rasd-1a2b3c4d&stderr=true&stdout=true",
  "verb": "create",
  "user": {
    "username": "kubernetes-admin",
    "groups": [
      "kubeadm:cluster-admins",
      "system:authenticated"
    ]
  },
  "sourceIPs": [
    "172.18.0.1"
  ],
  "userAgent": "kubectl/v1.37.0 (linux/amd64) kubernetes/f54c212",
  "objectRef": {
    "resource": "pods",
    "namespace": "rasd-1a2b3c4d",
    "name": "rasd-1a2b3c4d",
    "apiVersion": "v1",
    "subresource": "exec"
  },
  "responseStatus": {
    "metadata": {},
    "code": 101
  },
  "requestReceivedTimestamp": "2026-12-16T19:06:47.524729Z",
  "stageTimestamp": "2026-12-16T19:06:47.532711Z"
}
```

## Expected event → T1609_kubernetes_pod_exec

This is true positive *red: k8s_pod_exec emulation, id run in the pod with a service account's token* in [`tests/true_positive.jsonl`](../../../detect/detections/T1609_kubernetes_pod_exec/tests/true_positive.jsonl): CI proves on every change that it matches the rule.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "auditID": "c40ccb12-1cba-41ba-828f-973964f328eb",
  "stage": "ResponseStarted",
  "requestURI": "/api/v1/namespaces/rasd-1a2b3c4d/pods/rasd-1a2b3c4d/exec?command=id&container=rasd-1a2b3c4d&stderr=true&stdout=true",
  "verb": "get",
  "user": {
    "username": "system:serviceaccount:rasd-1a2b3c4d:rasd-1a2b3c4d",
    "groups": [
      "system:serviceaccounts",
      "system:serviceaccounts:rasd-1a2b3c4d",
      "system:authenticated"
    ]
  },
  "sourceIPs": [
    "172.18.0.1"
  ],
  "userAgent": "kubectl/v1.37.0 (linux/amd64) kubernetes/f54c212",
  "objectRef": {
    "resource": "pods",
    "namespace": "rasd-1a2b3c4d",
    "name": "rasd-1a2b3c4d",
    "apiVersion": "v1",
    "subresource": "exec"
  },
  "responseStatus": {
    "metadata": {},
    "code": 101
  },
  "requestReceivedTimestamp": "2026-12-16T19:06:47.722683Z",
  "stageTimestamp": "2026-12-16T19:06:47.729057Z"
}
```

## Expected event → T1609_kubernetes_pod_exec

This is true positive *red: k8s_pod_exec emulation, an ephemeral debug container added to the pod* in [`tests/true_positive.jsonl`](../../../detect/detections/T1609_kubernetes_pod_exec/tests/true_positive.jsonl): CI proves on every change that it matches the rule.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "auditID": "ca6d8afa-a643-4c1d-89d3-c69e90d0a02d",
  "stage": "ResponseComplete",
  "requestURI": "/api/v1/namespaces/rasd-1a2b3c4d/pods/rasd-1a2b3c4d/ephemeralcontainers",
  "verb": "patch",
  "user": {
    "username": "kubernetes-admin",
    "groups": [
      "kubeadm:cluster-admins",
      "system:authenticated"
    ]
  },
  "sourceIPs": [
    "172.18.0.1"
  ],
  "userAgent": "kubectl/v1.37.0 (linux/amd64) kubernetes/f54c212",
  "objectRef": {
    "resource": "pods",
    "namespace": "rasd-1a2b3c4d",
    "name": "rasd-1a2b3c4d",
    "apiVersion": "v1",
    "subresource": "ephemeralcontainers"
  },
  "responseStatus": {
    "metadata": {},
    "code": 200
  },
  "requestReceivedTimestamp": "2026-12-16T19:06:47.923505Z",
  "stageTimestamp": "2026-12-16T19:06:47.929607Z"
}
```

---

<sub>Generated by tools/red.py from test.yml · RASD · Continuous Detection Assurance Framework</sub>
