# Kubernetes cluster-admin Granted Through a Role Binding

<!-- rasd:facts:start -->
| | |
|---|---|
| **ATT&CK** | [T1098.006](https://attack.mitre.org/techniques/T1098/006/) Account Manipulation: Additional Container Cluster Roles (persistence, privilege-escalation) |
| **Severity** | `high` |
| **Maturity** | **SIEM-Ready** ([model](../../../docs/RASD_MATURITY_MODEL.md)) |
| **Engineering Score** | 100/100 · operational 60/100 |
| **Tests** | 9 true positive · 12 true negative · 15 technique mutations |
| **Proof** | 100% of rule mutants killed · fuzzer resistance 100% over 0 variants |
| **Behaviour proof** | 6 of 11 variants proven for every event · 2 known gaps, each with an engine-confirmed event · 3 exclusions proven quiet ([certificate](../../../docs/CERTIFICATES.md#t1098006-kubernetes-cluster-admin-granted-through-a-role-binding)) |
| **Parity** | KQL and SPL identical to the rule on 181 events (RASD's offline KQL / SPL model, not yet a live SIEM) |
| **Public data** | no public dataset records it yet · [why](public_evidence.md) |
| **Rule** | [`rule.yml`](rule.yml) · [KQL](../../../queries/kql/T1098.006_kubernetes_cluster_admin_binding.kql) · [SPL](../../../queries/spl/T1098.006_kubernetes_cluster_admin_binding.spl) |
| **Operations** | [triage](triage.md) · [response](response.md) · [closure](closure.md) · [tuning](tuning.yml) · [contract](contract.yml) |
| **Chain** | red: [k8s_cluster_admin_binding](../../../red/linux/k8s_cluster_admin_binding/) · DFIR: [container_account_manipulation](../../../dfir/playbooks/container_account_manipulation.md) · purple: [T1098.006_kubernetes_cluster_admin_binding](../../../purple/scenarios/T1098.006_kubernetes_cluster_admin_binding.md) |
<!-- rasd:facts:end -->

## Why this rule exists
cluster-admin is every right on every resource of the cluster. Binding it to an identity of one's own (a service
account made for the purpose, a user from a certificate or the cloud's identity provider) is how an intruder keeps a
cluster after the credential that let them in is revoked. Installers bind it once, when the cluster is created, and
some platform tools ask for it when installed; any other grant is a question for the cluster's owner.

## Telemetry required
The API server's audit log with role bindings at level `Request` or above: the role a binding names is in the request
body (`requestObject.roleRef`), which level `Metadata` leaves out. Splunk's `kube:apiserver:audit`, Microsoft Sentinel's
`AKSAudit` for AKS, the Elastic Kubernetes integration's `logs-kubernetes.audit_logs-*`; on a managed cluster the audit
log has to be exported.

## How the detection works
Selects the `ResponseComplete` record of a `create` or `update` of a `clusterrolebindings` or `rolebindings` object
whose `requestObject.roleRef.name` is `cluster-admin`, and any `patch` of the cluster's own ClusterRoleBinding named
`cluster-admin`, which binds the role to `system:masters` (an update sends the whole binding, roleRef included). It also
reads a binding of any role given a built-in controller's name, `system:controller:*`, by anyone but the API server:
the one attack the ATT&CK page cites (Aqua Nautilus, 2023) bound a near-admin ClusterRole of its own as
`system:controller:kube-controller` precisely because a cluster-admin binding "may set off alarms". A roleRef cannot change after a
binding is made, so a create, or an update that sends the whole object, names the role. The role is read by its name
alone, because the Elastic Kubernetes integration maps `requestObject.roleRef.name` and not its kind; a RoleBinding of
a namespaced Role someone named `cluster-admin` fires too, and deserves the same look. Refused requests (status
`Failure`) and the API server's own default bindings, reconciled as `system:apiserver` at every start (compared in
exact case), are left out.

## Evasion & coverage gaps
- A `patch` that adds subjects to another binding of cluster-admin carries no roleRef; the closer is the list of
  bindings that hold cluster-admin, kept in the SIEM from the cluster's state.
- A ClusterRole with every right under another name, bound under an ordinary name: its rules are in the ClusterRole's
  own record, not the binding's.
- Rights given outside RBAC: a client certificate in the group `system:masters` signed through an approved certificate
  signing request, an ABAC policy file or an authorization webhook.
- An audit policy that keeps role bindings at `Metadata` or `None` leaves the role out of the record.

## False positives & tuning
The installer's own binding at cluster creation (kubeadm writes `kubeadm:cluster-admins` as `kubernetes-super-admin`),
and operators or platform tools that install themselves with cluster-admin. Allow an installer in the SIEM by caller,
subject and binding name together, with its change record; never by identity in the rule.

## Offensive validation
`red/linux/k8s_cluster_admin_binding` creates a namespace named after the run marker with two service accounts in a
lab cluster, binds cluster-admin to one with a ClusterRoleBinding and a RoleBinding, checks the grant took effect,
binds `edit` to the other, binds a near-admin ClusterRole of its own as `system:controller:<namespace>`, has a
cluster-admin binding refused, then deletes everything. The CI job
`kubernetes-live` runs it on a throwaway kind cluster with role bindings audited at level Request.

## Test locally
```bash
rasd test --filter T1098.006
rasd parity --filter T1098.006 -v
rasd certify --filter T1098.006
```
