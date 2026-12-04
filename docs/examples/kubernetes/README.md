# Runner RBAC and admission example (Kubernetes 1.30+)

These source examples accompany `sandbox/kube.go`. They are not a chart or a
complete deployment. They assume the existing namespace `hyperplane-artex`.
No command in the offline suite contacts a cluster.

`rbac.yaml` defines the runner, task and reaper ServiceAccounts and two namespace
Roles and RoleBindings. Configure the runner Deployment with
`serviceAccountName: artex-runner` and:

```text
ARTEX_RUNNER_BACKEND=kubernetes
ARTEX_KUBE_NAMESPACE=hyperplane-artex
ARTEX_KUBE_SERVICE_ACCOUNT=artex-task
ARTEX_KUBE_DATA_CLAIM=artex-data
ARTEX_KUBE_TASKS_SUBPATH=tasks
ARTEX_KUBE_AUDIT_SUBPATH=egress-audit
```

Set `ARTEX_WORKER_IMAGE` and `ARTEX_EGRESS_PROXY_IMAGE` to the reviewed immutable
worker and proxy references, and replace the corresponding exact references in
`admission.yaml`. The `example.invalid` digests are deliberately non-deployable
fixture values, not released images. Leave `ARTEX_KUBE_RUNTIME_CLASS` unset.
The policy permits the backend's standard runtime and UID/GID 10001 contexts.
Custom images, claims, subpaths or runtimes require policy review and new tests.

The runner can create/get/list/delete pods and Services, get WebSocket
`pods/exec`, and create/get/list/update/delete NetworkPolicies. The backend uses
PUT to update policies and GET for exec; it needs no patch, watch, deletecollection,
POST exec, logs, attach, port-forward, Secret, PVC, ServiceAccount, Deployment,
node, namespace or cluster-wide permissions. Kubernetes authorizes WebSocket
exec as `get` on `pods/exec`, but admits it as **CONNECT**, not CREATE or GET.

The dedicated reaper has **only delete/get/list/watch** on pods, Services and
NetworkPolicies. It has no create, update, patch, exec, Secret, Deployment,
PostgreSQL custom-resource or other API permissions. Do not reuse the runner
ServiceAccount for a reaper or add grants when the runner is unavailable.
`artex-task` has no RoleBinding and disables token automount; admission also
requires `automountServiceAccountToken: false` on each task pod.

RBAC is additive: these guarantees require no additional grants to these
identities or their groups. RBAC cannot restrict list/delete by label, so the
reaper can delete static objects of those three kinds in this namespace. Keep
its existing label/UID checks and lifecycle guards. Its deployment must mount
only the drain credential and read-only `control/` receipt subdirectory, never
task data or database credentials. Kubernetes RBAC does not control PostgreSQL
connections: deployment NetworkPolicies must separately allow only DNS and the
panel/runner control ports and deny PostgreSQL 5432. No reaper workload, database
credential, or database access grant is supplied by these examples.

`admission.yaml` supplies cluster-scoped v1 ValidatingAdmissionPolicy and Binding,
both scoped by the built-in namespace-name label. The policy additionally matches
only `system:serviceaccount:hyperplane-artex:artex-runner`. There is no mutable
object-label match selector that the runner can remove to bypass enforcement.
`failurePolicy: Fail` and binding `validationActions: [Deny]` reject validation,
compilation, runtime and cost-budget failures for matching requests.

The checks cover exact task labels and generated names; pinned single-container
pods; tokenless identity; restricted security contexts; no Secret references
through env, envFrom, pull secrets or volumes; the shared PVC's task/audit
subdirectories; bounded memory `tmp` and `home`; ClusterIP proxy Services with
exact task selectors; and exact task NetworkPolicy pod selectors. UPDATE checks
also inspect old ownership and selectors so relabeling cannot adopt a static
object. DELETE validates `oldObject`, protecting static pods, Services and
policies from the runner. Static workloads must never carry the reserved runner
task labels or generated pod-name pattern. NetworkPolicy rule contents still
come from the existing scope-enforcing backend; this example constrains their
selection and ownership, not every egress rule.

CONNECT matches `pods/*` and permits only `pods/exec` whose `request.name` matches
`^artex-[wp]-[0-9a-f]{32}-[0-9a-f]{6}$`; other connect subresources are denied even
if future RBAC accidentally grants them. CONNECT's object is `PodExecOptions`,
not a Pod, so this check deliberately does not read its metadata or labels.
VAP cannot fetch the target pod to verify live ownership. Reserving this name
pattern for runner-created task pods is part of the deployment contract.
Kubernetes 1.30's [VAP plugin registers CONNECT](https://github.com/kubernetes/kubernetes/blob/v1.30.0/staging/src/k8s.io/apiserver/pkg/admission/plugin/policy/validating/plugin.go),
and its [rule API includes CONNECT](https://github.com/kubernetes/kubernetes/blob/v1.30.0/staging/src/k8s.io/api/admissionregistration/v1/types.go).
The offline tests exercise that plugin capability, the real namespace/resource
matcher, and CEL evaluator with PodExecOptions and allowed/forbidden names.
If a target distribution cannot enforce CONNECT, keep runner exec disabled
until a reviewed validating webhook implements the same namespace, identity,
subresource and name restrictions with `failurePolicy: Fail`, TLS and negative
CONNECT tests. Do not remove the CONNECT rule or grant unrestricted exec.

Before deployment, require Kubernetes >=1.30 and discovery of both stable v1
admission kinds, enable VAP admission, install and verify the policy and binding
before granting runner access, and check policy status for expression warnings.
The API version alone does not prove that admission is active. Do not start the
runner until isolated-cluster allowed and denied requests pass, including a real
WebSocket CONNECT. Missing policies/bindings or disabled admission are deployment
failures, not conditions `failurePolicy` can detect. Unrelated namespaces and
identities remain subject to their own RBAC/admission controls.

## Offline validation

From the repository root:

```bash
go test ./sandbox -run '^TestKubeAdmissionFixtures$' -count=1
go -C tests/kubeadmission test ./... -count=1
go -C tests/kubeadmission test -race ./... -count=1
go -C tests/kubeadmission vet ./...
```

The separate module pins the Kubernetes 1.30 matcher/CEL evaluator without
adding Kubernetes dependencies to ARTEX binaries. Its golden objects are checked
against the actual worker, proxy, Service and policy builders by the root module.
After a reviewed backend change, refresh with
`UPDATE_KUBE_ADMISSION_FIXTURES=1 go test ./sandbox -run '^TestKubeAdmissionFixtures$'`
and rerun both modules. Compilation downloads dependencies once; the tests need
no API server, kubeconfig, Docker or PostgreSQL. CI and `scripts/verify.sh` include
both modules.

Remaining deployment gates include real-cluster API/defaulting and CONNECT
validation, admission installation ordering and preflight, immutable release
images, CNI enforcement and static NetworkPolicies (including reaper database
denial), quota/storage enforcement, and the separate Job/chart integration.
These fixtures do not certify those gates or complete WP1.
