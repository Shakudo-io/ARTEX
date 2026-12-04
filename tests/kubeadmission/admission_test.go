package kubeadmission

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/version"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/policy/generic"
	"k8s.io/apiserver/pkg/admission/plugin/policy/matching"
	"k8s.io/apiserver/pkg/admission/plugin/policy/validating"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"
	"k8s.io/client-go/kubernetes/fake"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
)

const namespace = "hyperplane-artex"
const runner = "system:serviceaccount:hyperplane-artex:artex-runner"
const examples = "../../docs/examples/kubernetes/"

func documents(t *testing.T, name string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(examples + name)
	if err != nil {
		t.Fatal(err)
	}
	decoder := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	var result [][]byte
	for {
		var doc json.RawMessage
		err := decoder.Decode(&doc)
		if err == io.EOF {
			return result
		}
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, doc)
	}
}

func loadPolicy(t *testing.T) (*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding) {
	t.Helper()
	docs := documents(t, "admission.yaml")
	if len(docs) != 2 {
		t.Fatalf("got %d admission documents", len(docs))
	}
	p := &admissionv1.ValidatingAdmissionPolicy{}
	b := &admissionv1.ValidatingAdmissionPolicyBinding{}
	if err := json.Unmarshal(docs[0], p); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(docs[1], b); err != nil {
		t.Fatal(err)
	}
	return p, b
}

// Compile through the Kubernetes 1.30 CEL environment and evaluator, following
// validating.compilePolicy. No policy expression is reimplemented by the tests.
func compile(t *testing.T, p *admissionv1.ValidatingAdmissionPolicy, allowErrors bool) validating.Validator {
	t.Helper()
	compiler, err := plugincel.NewCompositedCompiler(environment.MustBaseEnvSet(version.MajorMinor(1, 30)))
	if err != nil {
		t.Fatal(err)
	}
	options := plugincel.OptionalVariableDeclarations{HasAuthorizer: true}
	var variables []plugincel.NamedExpressionAccessor
	for _, v := range p.Spec.Variables {
		variables = append(variables, &validating.Variable{Name: v.Name, Expression: v.Expression})
	}
	compiler.CompileAndStoreVariables(variables, options, environment.NewExpressions)
	var conditions, validations []plugincel.ExpressionAccessor
	for _, c := range p.Spec.MatchConditions {
		c := c
		conditions = append(conditions, (*matchconditions.MatchCondition)(&c))
	}
	for _, v := range p.Spec.Validations {
		validations = append(validations, &validating.ValidationCondition{Expression: v.Expression, Message: v.Message, Reason: v.Reason})
	}
	filter := func(expressions []plugincel.ExpressionAccessor) plugincel.Filter {
		f := compiler.Compile(expressions, options, environment.NewExpressions)
		if errs := f.CompilationErrors(); len(errs) > 0 && !allowErrors {
			t.Fatalf("CEL compile: %v", errs)
		}
		return f
	}
	return validating.NewValidator(filter(validations), matchconditions.NewMatcher(filter(conditions), p.Spec.FailurePolicy, "policy", "validate", p.Name), filter(nil), filter(nil), p.Spec.FailurePolicy)
}

type request struct {
	object, old                               *unstructured.Unstructured
	ns, identity, name, resource, subresource string
	operation                                 admission.Operation
}

func objects(t *testing.T) map[string]*unstructured.Unstructured {
	t.Helper()
	raw, err := os.ReadFile("testdata/objects.json")
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	result := map[string]*unstructured.Unstructured{}
	for k, v := range data {
		result[k] = &unstructured.Unstructured{Object: v}
	}
	return result
}

func create(obj *unstructured.Unstructured) request {
	resource := map[string]string{"Pod": "pods", "Service": "services", "NetworkPolicy": "networkpolicies"}[obj.GetKind()]
	return request{object: obj, ns: namespace, identity: runner, name: obj.GetName(), resource: resource, operation: admission.Create}
}

func evaluate(t *testing.T, p *admissionv1.ValidatingAdmissionPolicy, b *admissionv1.ValidatingAdmissionPolicyBinding, v validating.Validator, r request, budget int64) (bool, validating.ValidateResult) {
	t.Helper()
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: r.ns, Labels: map[string]string{"kubernetes.io/metadata.name": r.ns}}}
	if err := indexer.Add(ns); err != nil {
		t.Fatal(err)
	}
	matcher := generic.NewPolicyMatcher(matching.NewMatcher(corelisters.NewNamespaceLister(indexer), fake.NewSimpleClientset()))
	kind := schema.GroupVersionKind{Version: "v1", Kind: "PodExecOptions"}
	gvr := schema.GroupVersionResource{Version: "v1", Resource: r.resource}
	if r.resource == "networkpolicies" {
		gvr.Group = "networking.k8s.io"
	}
	var obj, old runtime.Object
	if r.object != nil {
		obj = r.object
		kind = r.object.GroupVersionKind()
	}
	if r.old != nil {
		old = r.old
		kind = r.old.GroupVersionKind()
	}
	// CONNECT receives PodExecOptions, never the target Pod. Admission uses
	// request.name; inspecting object.metadata would fail for an actual exec.
	if r.operation == admission.Connect {
		obj = &corev1.PodExecOptions{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "PodExecOptions"}, Container: "worker", Command: []string{"true"}, Stdout: true}
	}
	attr := admission.NewAttributesRecord(obj, old, kind, r.ns, r.name, gvr, r.subresource, r.operation, nil, false, &user.DefaultInfo{Name: r.identity})
	matched, _, _, err := matcher.DefinitionMatches(attr, nil, validating.NewValidatingAdmissionPolicyAccessor(p))
	if err != nil {
		t.Fatal(err)
	}
	bound, err := matcher.BindingMatches(attr, nil, validating.NewValidatingAdmissionPolicyBindingAccessor(b))
	if err != nil {
		t.Fatal(err)
	}
	if !matched || !bound {
		return false, validating.ValidateResult{}
	}
	versioned := &admission.VersionedAttributes{Attributes: attr, VersionedObject: obj, VersionedOldObject: old, VersionedKind: kind}
	return true, v.Validate(context.Background(), gvr, versioned, nil, ns, budget, nil)
}

func assertDecision(t *testing.T, result validating.ValidateResult, allow bool) {
	t.Helper()
	denied := false
	for _, d := range result.Decisions {
		if d.Action == validating.ActionDeny {
			denied = true
		}
	}
	if denied == allow {
		t.Fatalf("allow=%v, decisions=%+v", allow, result.Decisions)
	}
	if allow {
		for _, d := range result.Decisions {
			if d.Evaluation == validating.EvalError {
				t.Fatalf("unexpected evaluation error: %+v", d)
			}
		}
	}
}

func TestAdmissionAllowed(t *testing.T) {
	p, b := loadPolicy(t)
	v := compile(t, p, false)
	for name, obj := range objects(t) {
		t.Run(name, func(t *testing.T) {
			r := create(obj)
			for _, operation := range []admission.Operation{admission.Create, admission.Update, admission.Delete} {
				r.operation = operation
				r.object, r.old = obj, nil
				if operation == admission.Update {
					r.old = obj.DeepCopy()
				}
				if operation == admission.Delete {
					r.object, r.old = nil, obj
				}
				matched, result := evaluate(t, p, b, v, r, celconfig.RuntimeCELCostBudget)
				if !matched || len(result.Decisions) != len(p.Spec.Validations) {
					t.Fatalf("policy did not evaluate: %+v", result)
				}
				assertDecision(t, result, true)
			}
		})
	}
}

func set(obj *unstructured.Unstructured, value any, fields ...string) {
	if err := unstructured.SetNestedField(obj.Object, value, fields...); err != nil {
		panic(err)
	}
}
func first(obj *unstructured.Unstructured, field string) map[string]any {
	return obj.Object["spec"].(map[string]any)[field].([]any)[0].(map[string]any)
}

func TestAdmissionForbidden(t *testing.T) {
	p, b := loadPolicy(t)
	v := compile(t, p, false)
	cases := []struct {
		name, fixture string
		change        func(*unstructured.Unstructured)
	}{
		{"secret-volume", "worker", func(o *unstructured.Unstructured) {
			first(o, "volumes")["secret"] = map[string]any{"secretName": "panel"}
			delete(first(o, "volumes"), "persistentVolumeClaim")
		}},
		{"projected-volume", "worker", func(o *unstructured.Unstructured) {
			first(o, "volumes")["projected"] = map[string]any{"sources": []any{}}
			delete(first(o, "volumes"), "persistentVolumeClaim")
		}},
		{"hostPath", "worker", func(o *unstructured.Unstructured) {
			first(o, "volumes")["hostPath"] = map[string]any{"path": "/"}
			delete(first(o, "volumes"), "persistentVolumeClaim")
		}},
		{"other-pvc", "worker", func(o *unstructured.Unstructured) {
			first(o, "volumes")["persistentVolumeClaim"] = map[string]any{"claimName": "panel-keys"}
		}},
		{"service-account", "worker", func(o *unstructured.Unstructured) { set(o, "artex-runner", "spec", "serviceAccountName") }},
		{"token", "worker", func(o *unstructured.Unstructured) { set(o, true, "spec", "automountServiceAccountToken") }},
		{"privileged", "worker", func(o *unstructured.Unstructured) {
			first(o, "containers")["securityContext"].(map[string]any)["privileged"] = true
		}},
		{"escalation", "worker", func(o *unstructured.Unstructured) {
			first(o, "containers")["securityContext"].(map[string]any)["allowPrivilegeEscalation"] = true
		}},
		{"capability", "worker", func(o *unstructured.Unstructured) {
			first(o, "containers")["securityContext"].(map[string]any)["capabilities"].(map[string]any)["add"] = []any{"SYS_ADMIN"}
		}},
		{"root", "worker", func(o *unstructured.Unstructured) {
			first(o, "containers")["securityContext"].(map[string]any)["runAsUser"] = int64(0)
		}},
		{"seccomp", "worker", func(o *unstructured.Unstructured) {
			set(o, "Unconfined", "spec", "securityContext", "seccompProfile", "type")
		}},
		{"runtime-default-seccomp", "worker", func(o *unstructured.Unstructured) {
			set(o, map[string]any{"type": "RuntimeDefault"}, "spec", "securityContext", "seccompProfile")
		}},
		{"wrong-localhost-seccomp", "proxy", func(o *unstructured.Unstructured) {
			set(o, "other.json", "spec", "securityContext", "seccompProfile", "localhostProfile")
		}},
		{"missing-localhost-seccomp", "worker", func(o *unstructured.Unstructured) {
			set(o, map[string]any{"type": "Localhost"}, "spec", "securityContext", "seccompProfile")
		}},
		{"host-network", "worker", func(o *unstructured.Unstructured) { set(o, true, "spec", "hostNetwork") }},
		{"host-pid", "worker", func(o *unstructured.Unstructured) { set(o, true, "spec", "hostPID") }},
		{"init-container", "worker", func(o *unstructured.Unstructured) { set(o, []any{first(o, "containers")}, "spec", "initContainers") }},
		{"ephemeral-container", "worker", func(o *unstructured.Unstructured) {
			set(o, []any{first(o, "containers")}, "spec", "ephemeralContainers")
		}},
		{"sidecar", "worker", func(o *unstructured.Unstructured) {
			set(o, []any{first(o, "containers"), first(o, "containers")}, "spec", "containers")
		}},
		{"mutable-image", "worker", func(o *unstructured.Unstructured) { first(o, "containers")["image"] = "artex-worker:latest" }},
		{"other-digest", "proxy", func(o *unstructured.Unstructured) {
			first(o, "containers")["image"] = "attacker.invalid/proxy@sha256:" + strings.Repeat("a", 64)
		}},
		{"secret-env", "worker", func(o *unstructured.Unstructured) {
			first(o, "containers")["env"] = []any{map[string]any{"name": "PASSWORD", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "panel", "key": "password"}}}}
		}},
		{"secret-envFrom", "worker", func(o *unstructured.Unstructured) {
			first(o, "containers")["envFrom"] = []any{map[string]any{"secretRef": map[string]any{"name": "panel"}}}
		}},
		{"pull-secret", "worker", func(o *unstructured.Unstructured) {
			set(o, []any{map[string]any{"name": "panel"}}, "spec", "imagePullSecrets")
		}},
		{"root-data-mount", "worker", func(o *unstructured.Unstructured) {
			first(o, "containers")["volumeMounts"].([]any)[0].(map[string]any)["subPath"] = ""
		}},
		{"audit-in-worker", "worker", func(o *unstructured.Unstructured) {
			first(o, "containers")["volumeMounts"].([]any)[0].(map[string]any)["subPath"] = "egress-audit/admission-fixture"
		}},
		{"traversal", "worker", func(o *unstructured.Unstructured) {
			o.SetAnnotations(map[string]string{"artex.task": "../keys"})
			first(o, "containers")["volumeMounts"].([]any)[0].(map[string]any)["subPath"] = "tasks/../keys"
		}},
		{"subPathExpr", "worker", func(o *unstructured.Unstructured) {
			first(o, "containers")["volumeMounts"].([]any)[0].(map[string]any)["subPathExpr"] = "$(HOME)"
		}},
		{"disk-emptyDir", "worker", func(o *unstructured.Unstructured) {
			o.Object["spec"].(map[string]any)["volumes"].([]any)[1].(map[string]any)["emptyDir"].(map[string]any)["medium"] = ""
		}},
		{"unbounded-emptyDir", "worker", func(o *unstructured.Unstructured) {
			delete(o.Object["spec"].(map[string]any)["volumes"].([]any)[1].(map[string]any)["emptyDir"].(map[string]any), "sizeLimit")
		}},
		{"oversized-emptyDir", "worker", func(o *unstructured.Unstructured) {
			o.Object["spec"].(map[string]any)["volumes"].([]any)[1].(map[string]any)["emptyDir"].(map[string]any)["sizeLimit"] = "1Gi"
		}},
		{"nodeport", "service", func(o *unstructured.Unstructured) { set(o, "NodePort", "spec", "type") }},
		{"loadbalancer", "service", func(o *unstructured.Unstructured) { set(o, "LoadBalancer", "spec", "type") }},
		{"external-name", "service", func(o *unstructured.Unstructured) {
			set(o, "ExternalName", "spec", "type")
			set(o, "example.invalid", "spec", "externalName")
		}},
		{"external-ips", "service", func(o *unstructured.Unstructured) { set(o, []any{"192.0.2.1"}, "spec", "externalIPs") }},
		{"loadbalancer-field", "service", func(o *unstructured.Unstructured) { set(o, "192.0.2.1", "spec", "loadBalancerIP") }},
		{"panel-service-selector", "service", func(o *unstructured.Unstructured) { set(o, map[string]any{"app": "artex-panel"}, "spec", "selector") }},
		{"broad-service-selector", "service", func(o *unstructured.Unstructured) { set(o, map[string]any{}, "spec", "selector") }},
		{"panel-policy-selector", "worker-policy", func(o *unstructured.Unstructured) {
			set(o, map[string]any{"app": "artex-panel"}, "spec", "podSelector", "matchLabels")
		}},
		{"postgres-policy-selector", "proxy-policy", func(o *unstructured.Unstructured) {
			set(o, map[string]any{"app": "postgresql"}, "spec", "podSelector", "matchLabels")
		}},
		{"empty-policy-selector", "worker-policy", func(o *unstructured.Unstructured) { set(o, map[string]any{}, "spec", "podSelector") }},
		{"expression-policy-selector", "worker-policy", func(o *unstructured.Unstructured) {
			set(o, []any{map[string]any{"key": "app", "operator": "Exists"}}, "spec", "podSelector", "matchExpressions")
		}},
		{"static-policy-name", "worker-policy", func(o *unstructured.Unstructured) { o.SetName("default-deny") }},
		{"missing-labels", "worker", func(o *unstructured.Unstructured) { o.SetLabels(nil) }},
		{"static-workload-label", "worker", func(o *unstructured.Unstructured) { l := o.GetLabels(); l["app"] = "artex-panel"; o.SetLabels(l) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj := objects(t)[tc.fixture]
			tc.change(obj)
			matched, result := evaluate(t, p, b, v, create(obj), celconfig.RuntimeCELCostBudget)
			if !matched {
				t.Fatal("forbidden request skipped policy")
			}
			assertDecision(t, result, false)
		})
	}
}

func TestAdmissionStaticEdits(t *testing.T) {
	p, b := loadPolicy(t)
	v := compile(t, p, false)
	for _, fixture := range []string{"worker", "service", "worker-policy", "proxy-policy"} {
		for _, operation := range []admission.Operation{admission.Update, admission.Delete} {
			t.Run(fixture+"/"+string(operation), func(t *testing.T) {
				obj := objects(t)[fixture]
				old := obj.DeepCopy()
				old.SetLabels(map[string]string{"app": "postgresql"})
				if fixture == "worker-policy" || fixture == "proxy-policy" {
					set(old, map[string]any{"matchLabels": map[string]any{"app": "postgresql"}}, "spec", "podSelector")
				}
				r := create(obj)
				r.operation = operation
				r.old = old
				if operation == admission.Delete {
					r.object = nil
				}
				matched, result := evaluate(t, p, b, v, r, celconfig.RuntimeCELCostBudget)
				if !matched {
					t.Fatal("static edit skipped policy")
				}
				assertDecision(t, result, false)
			})
		}
	}
}

func TestAdmissionConnect(t *testing.T) {
	p, b := loadPolicy(t)
	v := compile(t, p, false)
	if !validating.NewPlugin(nil).Handles(admission.Connect) {
		t.Fatal("Kubernetes VAP plugin does not handle CONNECT; reviewed webhook required")
	}
	for _, name := range []string{objects(t)["worker"].GetName(), objects(t)["proxy"].GetName(), "artex-panel", "postgresql-0", "other", "artex-w-" + strings.Repeat("a", 32), "artex-w-" + strings.Repeat("a", 32) + "-ABCDEF", "artex-w-" + strings.Repeat("a", 32) + "-abcdef-extra", ""} {
		for _, sub := range []string{"exec", "attach", "portforward"} {
			t.Run(name+"/"+sub, func(t *testing.T) {
				r := request{ns: namespace, identity: runner, name: name, resource: "pods", subresource: sub, operation: admission.Connect}
				matched, result := evaluate(t, p, b, v, r, celconfig.RuntimeCELCostBudget)
				if !matched {
					t.Fatal("CONNECT skipped policy; reviewed webhook required")
				}
				allow := sub == "exec" && (name == objects(t)["worker"].GetName() || name == objects(t)["proxy"].GetName())
				assertDecision(t, result, allow)
			})
		}
	}
}

func TestAdmissionScope(t *testing.T) {
	p, b := loadPolicy(t)
	v := compile(t, p, false)
	for _, ns := range []string{namespace, "unrelated"} {
		for _, identity := range []string{runner, "system:serviceaccount:hyperplane-artex:artex-reaper", "system:serviceaccount:unrelated:artex-runner", "admin"} {
			for _, connect := range []bool{false, true} {
				r := create(objects(t)["worker"])
				set(r.object, "artex-runner", "spec", "serviceAccountName")
				r.ns = ns
				r.identity = identity
				if connect {
					r.operation = admission.Connect
					r.subresource = "exec"
					r.name = "artex-panel"
				}
				_, result := evaluate(t, p, b, v, r, celconfig.RuntimeCELCostBudget)
				inScope := ns == namespace && identity == runner
				if !inScope && len(result.Decisions) != 0 {
					t.Fatalf("unrelated request evaluated: %s %s", ns, identity)
				}
				assertDecision(t, result, !inScope)
			}
		}
	}
}

func TestAdmissionFailClosed(t *testing.T) {
	for _, failure := range []string{"runtime", "compile", "cost", "match-condition"} {
		t.Run(failure, func(t *testing.T) {
			p, b := loadPolicy(t)
			budget := int64(celconfig.RuntimeCELCostBudget)
			switch failure {
			case "runtime":
				p.Spec.Validations = append(p.Spec.Validations, admissionv1.Validation{Expression: "object.missing.field == true", Message: "runtime failure"})
			case "compile":
				p.Spec.Validations = append(p.Spec.Validations, admissionv1.Validation{Expression: "invalidCEL(", Message: "compile failure"})
			case "cost":
				budget = 0
			case "match-condition":
				p.Spec.MatchConditions = append(p.Spec.MatchConditions, admissionv1.MatchCondition{Name: "broken", Expression: "object.missing.field == true"})
			}
			v := compile(t, p, true)
			matched, result := evaluate(t, p, b, v, create(objects(t)["worker"]), budget)
			if !matched {
				t.Fatal("request skipped policy")
			}
			assertDecision(t, result, false)
			foundError := false
			for _, d := range result.Decisions {
				foundError = foundError || d.Evaluation == validating.EvalError
			}
			if !foundError {
				t.Fatalf("expected evaluator error: %+v", result)
			}
		})
	}
}
