// Package podmeta maps a pod UID to the pod's namespace, name and container
// names, so the batch builder can label the flows of a cgroup it only knows by
// the UID and container ID in its path.
//
// Each receptord pod serves one node, so the informer watches only the pods
// scheduled there (field selector spec.nodeName). Lookups are served from the
// informer cache and never reach the apiserver.
package podmeta

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// uidIndex is the name of the informer index keyed by pod UID.
const uidIndex = "podmeta/uid"

// Pod is the metadata of one pod.
type Pod struct {
	Namespace string
	Name      string
	UID       string
	// ContainerNames maps a bare container ID (the 64-hex ID without any
	// containerd:// or docker:// prefix) to the container's name. It covers
	// init, regular and ephemeral containers; a container that has not started
	// has no ID yet and is absent.
	ContainerNames map[string]string
}

// Lookup resolves a pod by its UID in the standard dashed form.
type Lookup interface {
	ByUID(uid string) (Pod, bool)
}

// Static is a fixed Lookup keyed by pod UID, for tests and bare-metal hosts
// that have no Kubernetes API.
type Static map[string]Pod

// ByUID implements Lookup.
func (s Static) ByUID(uid string) (Pod, bool) {
	p, ok := s[uid]
	return p, ok
}

// Informer is a Lookup backed by a node-scoped pod informer. It is safe for
// concurrent use.
type Informer struct {
	indexer cache.Indexer
}

// NewInformer starts a pod informer for the pods scheduled on nodeName and
// waits for its cache to sync. The informer runs until ctx is done. If ctx
// ends before the first sync (an unreachable apiserver, say) it returns an
// error wrapping ctx's.
func NewInformer(ctx context.Context, client kubernetes.Interface, nodeName string) (*Informer, error) {
	if nodeName == "" {
		// An empty selector value would match every unscheduled pod instead.
		return nil, fmt.Errorf("podmeta: node name is empty")
	}
	selector := fields.OneTermEqualSelector("spec.nodeName", nodeName).String()
	factory := informers.NewSharedInformerFactoryWithOptions(client, 0,
		informers.WithTweakListOptions(func(o *metav1.ListOptions) { o.FieldSelector = selector }))
	informer := factory.Core().V1().Pods().Informer()
	if err := informer.AddIndexers(cache.Indexers{uidIndex: indexByUID}); err != nil {
		return nil, fmt.Errorf("podmeta: add uid index: %w", err)
	}

	factory.Start(ctx.Done())
	if !cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		return nil, fmt.Errorf("podmeta: pod cache for node %q did not sync: %w", nodeName, ctx.Err())
	}
	return &Informer{indexer: informer.GetIndexer()}, nil
}

// ByUID implements Lookup. The returned Pod is a copy that the caller may keep
// and modify.
func (i *Informer) ByUID(uid string) (Pod, bool) {
	objs, err := i.indexer.ByIndex(uidIndex, uid)
	if err != nil || len(objs) == 0 {
		return Pod{}, false
	}
	p, ok := objs[0].(*corev1.Pod)
	if !ok {
		return Pod{}, false
	}
	return fromAPI(p), true
}

// indexByUID is the uidIndex index function. A returned error would panic the
// indexer, so anything that is not a pod with a UID is simply not indexed.
func indexByUID(obj any) ([]string, error) {
	p, ok := obj.(*corev1.Pod)
	if !ok || p.UID == "" {
		return nil, nil
	}
	return []string{string(p.UID)}, nil
}

// fromAPI copies what Pod needs out of a cached API object, which must not be
// modified.
func fromAPI(p *corev1.Pod) Pod {
	st := &p.Status
	names := make(map[string]string, len(st.InitContainerStatuses)+len(st.ContainerStatuses)+len(st.EphemeralContainerStatuses))
	for _, group := range [][]corev1.ContainerStatus{st.InitContainerStatuses, st.ContainerStatuses, st.EphemeralContainerStatuses} {
		for _, c := range group {
			if id := bareContainerID(c.ContainerID); id != "" {
				names[id] = c.Name
			}
		}
	}
	return Pod{Namespace: p.Namespace, Name: p.Name, UID: string(p.UID), ContainerNames: names}
}

// bareContainerID strips the runtime scheme ("containerd://", "docker://",
// "cri-o://") from a container status ID.
func bareContainerID(id string) string {
	if _, bare, ok := strings.Cut(id, "://"); ok {
		return bare
	}
	return id
}
