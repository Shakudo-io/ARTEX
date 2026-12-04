package kubeadmission

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Compare the full permission set, so new wildcard, subresource, non-resource
// URL or unrelated API grants fail even if the allowed examples still work.
func TestRBAC(t *testing.T) {
	roles := map[string]rbacv1.Role{}
	bindings := map[string]rbacv1.RoleBinding{}
	accounts := map[string]corev1.ServiceAccount{}
	for _, raw := range documents(t, "rbac.yaml") {
		var header struct{ Kind string }
		if err := json.Unmarshal(raw, &header); err != nil {
			t.Fatal(err)
		}
		switch header.Kind {
		case "Role":
			var role rbacv1.Role
			if err := json.Unmarshal(raw, &role); err != nil {
				t.Fatal(err)
			}
			if role.Namespace != namespace || roles[role.Name].Name != "" {
				t.Fatalf("unexpected or duplicate Role: %+v", role)
			}
			roles[role.Name] = role
		case "RoleBinding":
			var binding rbacv1.RoleBinding
			if err := json.Unmarshal(raw, &binding); err != nil {
				t.Fatal(err)
			}
			if binding.Namespace != namespace || bindings[binding.Name].Name != "" {
				t.Fatalf("unexpected or duplicate RoleBinding: %+v", binding)
			}
			bindings[binding.Name] = binding
		case "ServiceAccount":
			var account corev1.ServiceAccount
			if err := json.Unmarshal(raw, &account); err != nil {
				t.Fatal(err)
			}
			if account.Namespace != namespace || accounts[account.Name].Name != "" {
				t.Fatalf("unexpected or duplicate ServiceAccount: %+v", account)
			}
			accounts[account.Name] = account
		default:
			t.Fatalf("unexpected RBAC resource %q (no cluster-scoped grants)", header.Kind)
		}
	}
	if len(roles) != 2 || len(bindings) != 2 || len(accounts) != 3 {
		t.Fatalf("unexpected identities: roles=%v bindings=%v accounts=%v", roles, bindings, accounts)
	}
	for _, name := range []string{"artex-runner", "artex-reaper"} {
		role, ok := roles[name]
		if !ok {
			t.Fatalf("missing Role %s", name)
		}
		actual := []string{}
		for _, rule := range role.Rules {
			if len(rule.NonResourceURLs) != 0 || len(rule.ResourceNames) != 0 {
				t.Fatalf("unexpected rule: %+v", rule)
			}
			for _, group := range rule.APIGroups {
				for _, resource := range rule.Resources {
					for _, verb := range rule.Verbs {
						actual = append(actual, group+"/"+resource+":"+verb)
					}
				}
			}
		}
		expected := []string{}
		for _, resource := range []string{"pods", "services", "networking.k8s.io/networkpolicies"} {
			verbs := []string{"create", "get", "list", "delete"}
			if name == "artex-reaper" {
				verbs = []string{"delete", "get", "list", "watch"}
			}
			if name == "artex-runner" && resource == "networking.k8s.io/networkpolicies" {
				verbs = append(verbs, "update")
			}
			if resource == "pods" || resource == "services" {
				resource = "/" + resource
			}
			for _, verb := range verbs {
				expected = append(expected, resource+":"+verb)
			}
		}
		if name == "artex-runner" {
			expected = append(expected, "/pods/exec:get")
		}
		slices.Sort(actual)
		slices.Sort(expected)
		if !reflect.DeepEqual(actual, expected) {
			t.Fatalf("%s permissions = %v, want %v", name, actual, expected)
		}
		binding := bindings[name]
		if binding.RoleRef != (rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name}) ||
			!reflect.DeepEqual(binding.Subjects, []rbacv1.Subject{{Kind: "ServiceAccount", Name: name, Namespace: namespace}}) {
			t.Fatalf("%s binding crosses identity or namespace: %+v", name, binding)
		}
		if accounts[name].Name != name {
			t.Fatalf("missing ServiceAccount %s", name)
		}
	}
	task := accounts["artex-task"]
	if task.AutomountServiceAccountToken == nil || *task.AutomountServiceAccountToken {
		t.Fatal("task account must disable token automount")
	}
}

func TestAdmissionConfiguration(t *testing.T) {
	p, b := loadPolicy(t)
	if p.APIVersion != "admissionregistration.k8s.io/v1" || b.APIVersion != p.APIVersion ||
		p.Kind != "ValidatingAdmissionPolicy" || b.Kind != "ValidatingAdmissionPolicyBinding" {
		t.Fatal("admission requires the Kubernetes 1.30 stable v1 API")
	}
	if p.Namespace != "" || b.Namespace != "" {
		t.Fatal("admission policy and binding must be cluster-scoped")
	}
	if p.Spec.FailurePolicy == nil || string(*p.Spec.FailurePolicy) != "Fail" ||
		!reflect.DeepEqual(b.Spec.ValidationActions, []admissionv1.ValidationAction{admissionv1.Deny}) {
		t.Fatal("admission must fail closed with Deny")
	}
	if p.Name != b.Spec.PolicyName {
		t.Fatal("binding must reference the policy")
	}
	selector := &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": namespace}}
	if !reflect.DeepEqual(p.Spec.MatchConstraints.NamespaceSelector, selector) ||
		!reflect.DeepEqual(b.Spec.MatchResources.NamespaceSelector, selector) {
		t.Fatal("policy and binding must independently scope the namespace")
	}
	if !reflect.DeepEqual(p.Spec.MatchConstraints.ObjectSelector, &metav1.LabelSelector{}) || !reflect.DeepEqual(b.Spec.MatchResources.ObjectSelector, &metav1.LabelSelector{}) {
		t.Fatal("mutable object labels must not bypass admission")
	}
	if len(p.Spec.MatchConditions) != 1 || p.Spec.MatchConditions[0].Expression != "request.userInfo.username == '"+runner+"'" {
		t.Fatal("policy must scope the exact runner ServiceAccount username")
	}
}
