package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Keep the offline admission suite tied to objects produced by the backend.
// UPDATE_KUBE_ADMISSION_FIXTURES=1 refreshes the reviewed golden objects.
func TestKubeAdmissionFixtures(t *testing.T) {
	// Pin the cluster Service IP used in the proxy deny list so the golden
	// objects are identical on developer machines and CI runners.
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.43.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.Namespace = "hyperplane-artex"
		c.ServiceAccount = "artex-task"
		c.WorkerImage = "example.invalid/artex-worker@sha256:1111111111111111111111111111111111111111111111111111111111111111"
		c.ProxyImage = "example.invalid/artex-egress-proxy@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	})
	kt := &kubeTask{taskID: "admission-fixture", hash: kubeTaskHash("admission-fixture"), scopeHash: sha256Hex("fixture"), proxyIP: "10.96.0.10"}
	objects := map[string]any{
		"worker":        b.workerPodObj("artex-w-"+kt.hash+"-abcdef", kt),
		"proxy":         b.proxyPodObj("artex-p-"+kt.hash+"-123abc", kt, nil, nil),
		"service":       b.proxyServiceObj("artex-p-"+kt.hash, kt),
		"worker-policy": b.workerPolicyObj("artex-w-"+kt.hash, kt),
		"proxy-policy":  b.proxyPolicyObj("artex-p-"+kt.hash, kt, nil),
	}
	raw, err := json.MarshalIndent(objects, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join("..", "tests", "kubeadmission", "testdata", "objects.json")
	if os.Getenv("UPDATE_KUBE_ADMISSION_FIXTURES") == "1" {
		if err := os.WriteFile(file, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(golden, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("admission fixtures differ from backend objects; review and refresh with UPDATE_KUBE_ADMISSION_FIXTURES=1\ngot: %s\nwant: %s", raw, golden)
	}
}
