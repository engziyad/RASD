# Sample output · Kubernetes cluster-admin bound to a service account with a ClusterRoleBinding and a RoleBinding

Expected output, not a capture from a real host. The run marker is random on every run.

## Console

```text
[T1098.006] Create a namespace named after the marker with two service accounts, bind cluster-admin to one with a ClusterRoleBinding and a RoleBinding, bind edit to the other, bind a near-admin ClusterRole under a controller's name, have a cluster-admin binding refused, then delete everything
created namespace rasd-1a2b3c4d with two service accounts
bound cluster-admin to rasd-1a2b3c4d:rasd-1a2b3c4d with the ClusterRoleBinding rasd-1a2b3c4d
bound cluster-admin to rasd-1a2b3c4d:rasd-1a2b3c4d in namespace rasd-1a2b3c4d with the RoleBinding rasd-1a2b3c4d-admin
the service account may now do anything in the cluster: yes
bound edit to rasd-1a2b3c4d:rasd-1a2b3c4d-denied in namespace rasd-1a2b3c4d
bound the near-admin ClusterRole rasd-1a2b3c4d to rasd-1a2b3c4d:rasd-1a2b3c4d under the controller's name system:controller:rasd-1a2b3c4d
the service account without the right was refused
deleted the ClusterRoleBindings, the ClusterRole rasd-1a2b3c4d and namespace rasd-1a2b3c4d
[cleanup] verified: no ClusterRoleBinding, ClusterRole or namespace of the run (rasd-1a2b3c4d)
```

## Expected event → T1098.006_kubernetes_cluster_admin_binding

This is true positive *red: k8s_cluster_admin_binding emulation, cluster-admin bound with a ClusterRoleBinding* in [`tests/true_positive.jsonl`](../../../detect/detections/T1098.006_kubernetes_cluster_admin_binding/tests/true_positive.jsonl): CI proves on every change that it matches the rule.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Request",
  "auditID": "b3106ca7-80cd-40bc-9eaa-e60f0fb0db49",
  "stage": "ResponseComplete",
  "requestURI": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?fieldManager=kubectl-create&fieldValidation=Strict",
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
    "resource": "clusterrolebindings",
    "name": "rasd-1a2b3c4d",
    "apiGroup": "rbac.authorization.k8s.io",
    "apiVersion": "v1"
  },
  "responseStatus": {
    "metadata": {},
    "code": 201
  },
  "requestReceivedTimestamp": "2026-12-16T19:04:50.140818Z",
  "stageTimestamp": "2026-12-16T19:04:50.143572Z",
  "requestObject": {
    "kind": "ClusterRoleBinding",
    "apiVersion": "rbac.authorization.k8s.io/v1",
    "metadata": {
      "name": "rasd-1a2b3c4d"
    },
    "subjects": [
      {
        "kind": "ServiceAccount",
        "name": "rasd-1a2b3c4d",
        "namespace": "rasd-1a2b3c4d"
      }
    ],
    "roleRef": {
      "apiGroup": "rbac.authorization.k8s.io",
      "kind": "ClusterRole",
      "name": "cluster-admin"
    }
  }
}
```

## Expected event → T1098.006_kubernetes_cluster_admin_binding

This is true positive *red: k8s_cluster_admin_binding emulation, cluster-admin bound with a RoleBinding in the namespace* in [`tests/true_positive.jsonl`](../../../detect/detections/T1098.006_kubernetes_cluster_admin_binding/tests/true_positive.jsonl): CI proves on every change that it matches the rule.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Request",
  "auditID": "10c07986-809f-41f4-b4ef-17a7b28284d1",
  "stage": "ResponseComplete",
  "requestURI": "/apis/rbac.authorization.k8s.io/v1/namespaces/rasd-1a2b3c4d/rolebindings?fieldManager=kubectl-create&fieldValidation=Strict",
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
    "resource": "rolebindings",
    "namespace": "rasd-1a2b3c4d",
    "name": "rasd-1a2b3c4d-admin",
    "apiGroup": "rbac.authorization.k8s.io",
    "apiVersion": "v1"
  },
  "responseStatus": {
    "metadata": {},
    "code": 201
  },
  "requestReceivedTimestamp": "2026-12-16T19:04:50.223077Z",
  "stageTimestamp": "2026-12-16T19:04:50.225678Z",
  "requestObject": {
    "kind": "RoleBinding",
    "apiVersion": "rbac.authorization.k8s.io/v1",
    "metadata": {
      "name": "rasd-1a2b3c4d-admin",
      "namespace": "rasd-1a2b3c4d"
    },
    "subjects": [
      {
        "kind": "ServiceAccount",
        "name": "rasd-1a2b3c4d",
        "namespace": "rasd-1a2b3c4d"
      }
    ],
    "roleRef": {
      "apiGroup": "rbac.authorization.k8s.io",
      "kind": "ClusterRole",
      "name": "cluster-admin"
    }
  }
}
```

## Expected event → T1098.006_kubernetes_cluster_admin_binding

This is true positive *red: k8s_cluster_admin_binding emulation, a near-admin ClusterRole bound under a controller's name* in [`tests/true_positive.jsonl`](../../../detect/detections/T1098.006_kubernetes_cluster_admin_binding/tests/true_positive.jsonl): CI proves on every change that it matches the rule.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Request",
  "auditID": "05539a82-8f65-4940-afe3-3227d86886c7",
  "stage": "ResponseComplete",
  "requestURI": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?fieldManager=kubectl-create&fieldValidation=Strict",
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
    "resource": "clusterrolebindings",
    "name": "system:controller:rasd-1a2b3c4d",
    "apiGroup": "rbac.authorization.k8s.io",
    "apiVersion": "v1"
  },
  "responseStatus": {
    "metadata": {},
    "code": 201
  },
  "requestReceivedTimestamp": "2026-12-16T19:40:37.580816Z",
  "stageTimestamp": "2026-12-16T19:40:37.584011Z",
  "requestObject": {
    "kind": "ClusterRoleBinding",
    "apiVersion": "rbac.authorization.k8s.io/v1",
    "metadata": {
      "name": "system:controller:rasd-1a2b3c4d"
    },
    "subjects": [
      {
        "kind": "ServiceAccount",
        "name": "rasd-1a2b3c4d",
        "namespace": "rasd-1a2b3c4d"
      }
    ],
    "roleRef": {
      "apiGroup": "rbac.authorization.k8s.io",
      "kind": "ClusterRole",
      "name": "rasd-1a2b3c4d"
    }
  }
}
```

---

<sub>Generated by tools/red.py from test.yml · RASD · Continuous Detection Assurance Framework</sub>
