package sandbox

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Reaper has only a namespace API client. It never builds a backend, creates
// resources, execs pods, reads Deployments/Secrets, or connects to PostgreSQL.
type Reaper struct{ client *kubeClient }

func NewReaperFromEnv() (*Reaper, error) {
	namespace := strings.TrimSpace(os.Getenv("ARTEX_KUBE_NAMESPACE"))
	if namespace == "" {
		return nil, fmt.Errorf("ARTEX_KUBE_NAMESPACE required")
	}
	server := strings.TrimSpace(os.Getenv("ARTEX_KUBE_API_SERVER"))
	if server == "" {
		server = "https://kubernetes.default.svc"
	}
	c, err := newKubeClient(server, kubeSATokenPath, kubeSACAPath, namespace, false)
	if err != nil {
		return nil, err
	}
	return &Reaper{client: c}, nil
}
func (r *Reaper) Cleanup(ctx context.Context, check func() error) error {
	// Pods must disappear before network policies are removed. UID preconditions
	// prevent deleting an object that replaced a name after list.
	for _, kind := range []string{"pods", "services", "networkpolicies"} {
		path := r.client.nsPath(kind)
		selector := "?labelSelector=" + url.QueryEscape(LabelManagedBy+"="+ManagedByRunner)
		for {
			var list struct {
				Items []struct {
					Metadata kubeObjectMeta `json:"metadata"`
				} `json:"items"`
				Metadata struct {
					Continue string `json:"continue"`
				} `json:"metadata"`
			}
			if err := r.client.do(ctx, http.MethodGet, path+selector, nil, &list); err != nil {
				return err
			}
			// A partial list cannot establish absence. Fail without deleting it.
			if list.Metadata.Continue != "" {
				return fmt.Errorf("unexpected paginated reaper list")
			}
			if len(list.Items) == 0 {
				break
			}
			for _, it := range list.Items {
				if it.Metadata.Labels[LabelManagedBy] != ManagedByRunner || it.Metadata.UID == "" {
					return fmt.Errorf("invalid runner object metadata")
				}
				if err := check(); err != nil {
					return err
				}
				if _, err := r.client.deleteObj(ctx, kind, it.Metadata.Name, it.Metadata.UID); err != nil {
					return err
				}
			}
			// Await all kinds, not just pods. DeletionTimestamp is not absence.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return check()
}
