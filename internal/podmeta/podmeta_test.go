package podmeta

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var (
	_ Lookup = (*Informer)(nil)
	_ Lookup = Static(nil)
)

const (
	thisNode  = "node-a"
	otherNode = "node-b"

	uidLocal  = "11111111-aaaa-4bbb-8ccc-000000000001"
	uidOther  = "22222222-aaaa-4bbb-8ccc-000000000002"
	uidLater  = "33333333-aaaa-4bbb-8ccc-000000000003"
	uidOther2 = "44444444-aaaa-4bbb-8ccc-000000000004"

	idApp     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idSidecar = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idInit    = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	idDebug   = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	idOther   = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

func podOn(node, ns, name, uid string, statuses corev1.PodStatus) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(uid)},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     statuses,
	}
}

func cs(name, containerID string) corev1.ContainerStatus {
	return corev1.ContainerStatus{Name: name, ContainerID: containerID}
}

// nodeScope makes the fake clientset behave like an apiserver for the one
// feature the informer depends on: it applies the field selector of list and
// watch requests (the fake ignores it) and records which selectors it saw.
type nodeScope struct {
	mu        sync.Mutex
	listSels  []string
	watchSels []string
	watching  chan struct{}
	once      sync.Once
}

func scopeToSelector(client *fake.Clientset) *nodeScope {
	s := &nodeScope{watching: make(chan struct{})}
	matches := func(sel fields.Selector, obj runtime.Object) bool {
		p, ok := obj.(*corev1.Pod)
		return ok && sel.Matches(fields.Set{"spec.nodeName": p.Spec.NodeName})
	}
	client.PrependReactor("list", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		sel := action.(k8stesting.ListAction).GetListRestrictions().Fields
		s.mu.Lock()
		s.listSels = append(s.listSels, sel.String())
		s.mu.Unlock()
		obj, err := client.Tracker().List(action.GetResource(), corev1.SchemeGroupVersion.WithKind("Pod"), action.GetNamespace())
		if err != nil {
			return true, nil, err
		}
		in := obj.(*corev1.PodList)
		out := &corev1.PodList{ListMeta: in.ListMeta}
		for i := range in.Items {
			if matches(sel, &in.Items[i]) {
				out.Items = append(out.Items, in.Items[i])
			}
		}
		return true, out, nil
	})
	client.PrependWatchReactor("pods", func(action k8stesting.Action) (bool, watch.Interface, error) {
		sel := action.(k8stesting.WatchAction).GetWatchRestrictions().Fields
		s.mu.Lock()
		s.watchSels = append(s.watchSels, sel.String())
		s.mu.Unlock()
		w, err := client.Tracker().Watch(action.GetResource(), action.GetNamespace())
		if err != nil {
			return true, nil, err
		}
		s.once.Do(func() { close(s.watching) })
		return true, watch.Filter(w, func(e watch.Event) (watch.Event, bool) {
			return e, matches(sel, e.Object)
		}), nil
	})
	return s
}

// awaitWatch blocks until the informer has an open watch. The fake tracker
// does not replay events from a resourceVersion, so a pod created before the
// watch exists would be lost.
func (s *nodeScope) awaitWatch(t *testing.T) {
	t.Helper()
	select {
	case <-s.watching:
	case <-time.After(5 * time.Second):
		t.Fatal("informer never opened a pod watch")
	}
}

func (s *nodeScope) selectors() (list, watch []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.listSels...), append([]string(nil), s.watchSels...)
}

func startInformer(t *testing.T, client *fake.Clientset) *Informer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	inf, err := NewInformer(ctx, client, thisNode)
	if err != nil {
		t.Fatalf("NewInformer: %v", err)
	}
	return inf
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func eventuallyPod(t *testing.T, l Lookup, uid string) Pod {
	t.Helper()
	var p Pod
	eventually(t, "pod "+uid+" to resolve", func() bool {
		var ok bool
		p, ok = l.ByUID(uid)
		return ok
	})
	return p
}

func TestInformerByUID(t *testing.T) {
	local := podOn(thisNode, "shop", "cart-0", uidLocal, corev1.PodStatus{
		InitContainerStatuses: []corev1.ContainerStatus{cs("migrate", "containerd://"+idInit)},
		ContainerStatuses: []corev1.ContainerStatus{
			cs("app", "containerd://"+idApp),
			cs("sidecar", "docker://"+idSidecar),
			cs("pending", ""), // created but not started: no ID yet
		},
		EphemeralContainerStatuses: []corev1.ContainerStatus{cs("debugger", "containerd://"+idDebug)},
	})
	other := podOn(otherNode, "shop", "cart-1", uidOther, corev1.PodStatus{
		ContainerStatuses: []corev1.ContainerStatus{cs("app", "containerd://"+idOther)},
	})
	client := fake.NewClientset(local, other)
	scope := scopeToSelector(client)

	inf := startInformer(t, client)

	got, ok := inf.ByUID(uidLocal)
	if !ok {
		t.Fatal("pod on this node did not resolve after NewInformer returned")
	}
	if got.Namespace != "shop" || got.Name != "cart-0" || got.UID != uidLocal {
		t.Errorf("identity = %q/%q uid %q, want shop/cart-0 uid %s", got.Namespace, got.Name, got.UID, uidLocal)
	}
	wantNames := map[string]string{
		idInit:    "migrate",
		idApp:     "app",
		idSidecar: "sidecar",
		idDebug:   "debugger",
	}
	if len(got.ContainerNames) != len(wantNames) {
		t.Errorf("ContainerNames = %v, want %v", got.ContainerNames, wantNames)
	}
	for id, name := range wantNames {
		if got.ContainerNames[id] != name {
			t.Errorf("ContainerNames[%s] = %q, want %q", id, got.ContainerNames[id], name)
		}
	}

	if p, ok := inf.ByUID(uidOther); ok {
		t.Errorf("pod on %s resolved on %s: %+v", otherNode, thisNode, p)
	}
	if p, ok := inf.ByUID("not-a-uid"); ok {
		t.Errorf("unknown uid resolved: %+v", p)
	}

	list, watches := scope.selectors()
	const wantSel = "spec.nodeName=" + thisNode
	if len(list) == 0 || len(watches) == 0 {
		t.Fatalf("selectors seen: list %v, watch %v; want at least one of each", list, watches)
	}
	for _, s := range append(append([]string(nil), list...), watches...) {
		if s != wantSel {
			t.Errorf("request used field selector %q, want %q", s, wantSel)
		}
	}

	// A pod scheduled here after start shows up through the watch; one on
	// another node never does.
	scope.awaitWatch(t)
	pods := client.CoreV1().Pods("shop")
	if _, err := pods.Create(context.Background(), podOn(otherNode, "shop", "cart-2", uidOther2, corev1.PodStatus{}), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	later := podOn(thisNode, "shop", "cart-3", uidLater, corev1.PodStatus{
		ContainerStatuses: []corev1.ContainerStatus{cs("app", "containerd://"+idOther)},
	})
	if _, err := pods.Create(context.Background(), later, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	p := eventuallyPod(t, inf, uidLater)
	if p.Name != "cart-3" || p.ContainerNames[idOther] != "app" {
		t.Errorf("late pod = %+v, want cart-3 with %s=app", p, idOther)
	}
	if p, ok := inf.ByUID(uidOther2); ok {
		t.Errorf("late pod on %s resolved on %s: %+v", otherNode, thisNode, p)
	}
}

func TestInformerFollowsUpdatesAndDeletes(t *testing.T) {
	const ns = "shop"
	p := podOn(thisNode, ns, "cart-0", uidLocal, corev1.PodStatus{
		ContainerStatuses: []corev1.ContainerStatus{cs("app", "containerd://"+idApp)},
	})
	client := fake.NewClientset(p)
	scope := scopeToSelector(client)
	inf := startInformer(t, client)
	scope.awaitWatch(t)

	// The container restarts under a new ID and the pod gains a sidecar.
	p = p.DeepCopy()
	p.Status.ContainerStatuses = []corev1.ContainerStatus{
		cs("app", "containerd://"+idOther),
		cs("sidecar", "containerd://"+idSidecar),
	}
	if _, err := client.CoreV1().Pods(ns).Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "restarted container ID", func() bool {
		got, _ := inf.ByUID(uidLocal)
		return got.ContainerNames[idOther] == "app" && got.ContainerNames[idSidecar] == "sidecar"
	})
	if got, _ := inf.ByUID(uidLocal); got.ContainerNames[idApp] != "" {
		t.Errorf("stale container ID still mapped: %v", got.ContainerNames)
	}

	if err := client.CoreV1().Pods(ns).Delete(context.Background(), "cart-0", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "deleted pod to disappear", func() bool {
		_, ok := inf.ByUID(uidLocal)
		return !ok
	})
}

func TestInformerByUIDReturnsACopy(t *testing.T) {
	client := fake.NewClientset(podOn(thisNode, "shop", "cart-0", uidLocal, corev1.PodStatus{
		ContainerStatuses: []corev1.ContainerStatus{cs("app", "containerd://"+idApp)},
	}))
	scopeToSelector(client)
	inf := startInformer(t, client)

	first, ok := inf.ByUID(uidLocal)
	if !ok {
		t.Fatal("pod did not resolve")
	}
	first.ContainerNames[idApp] = "mutated"
	first.ContainerNames["extra"] = "x"

	second, _ := inf.ByUID(uidLocal)
	if second.ContainerNames[idApp] != "app" || len(second.ContainerNames) != 1 {
		t.Errorf("caller mutation leaked into the cache: %v", second.ContainerNames)
	}
}

// TestInformerConcurrent runs readers against a stream of pod events; the
// race detector is the assertion.
func TestInformerConcurrent(t *testing.T) {
	client := fake.NewClientset(podOn(thisNode, "shop", "cart-0", uidLocal, corev1.PodStatus{
		ContainerStatuses: []corev1.ContainerStatus{cs("app", "containerd://"+idApp)},
	}))
	scope := scopeToSelector(client)
	inf := startInformer(t, client)
	scope.awaitWatch(t)

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if p, ok := inf.ByUID(uidLocal); ok {
					_ = p.ContainerNames[idApp]
					p.ContainerNames["scratch"] = "w" // own copy
				}
			}
		}()
	}

	last := fmt.Sprintf("%064x", 99)
	for i := range 100 {
		p := podOn(thisNode, "shop", "cart-0", uidLocal, corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{cs("app", fmt.Sprintf("containerd://%064x", i))},
		})
		if i == 99 {
			p.Status.ContainerStatuses[0].ContainerID = "containerd://" + last
		}
		if _, err := client.CoreV1().Pods("shop").Update(context.Background(), p, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "final update", func() bool {
		p, ok := inf.ByUID(uidLocal)
		return ok && p.ContainerNames[last] == "app"
	})
	close(stop)
	readers.Wait()
}

func TestNewInformerSyncFailsWithContext(t *testing.T) {
	client := fake.NewClientset()
	client.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver unreachable")
	})
	client.PrependWatchReactor("pods", func(k8stesting.Action) (bool, watch.Interface, error) {
		return true, nil, errors.New("apiserver unreachable")
	})

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	inf, err := NewInformer(ctx, client, thisNode)
	if err == nil {
		t.Fatalf("NewInformer = %v, nil; want an error when the cache cannot sync", inf)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want it to wrap context.DeadlineExceeded", err)
	}
	if inf != nil {
		t.Errorf("informer = %v on error, want nil", inf)
	}
}

func TestNewInformerRejectsEmptyNode(t *testing.T) {
	if _, err := NewInformer(context.Background(), fake.NewClientset(), ""); err == nil {
		t.Fatal("NewInformer with an empty node name succeeded; its selector would match unscheduled pods")
	}
}

func TestStatic(t *testing.T) {
	s := Static{uidLocal: {Namespace: "shop", Name: "cart-0", UID: uidLocal, ContainerNames: map[string]string{idApp: "app"}}}
	got, ok := s.ByUID(uidLocal)
	if !ok || got.Name != "cart-0" || got.ContainerNames[idApp] != "app" {
		t.Errorf("ByUID(%s) = %+v, %v", uidLocal, got, ok)
	}
	if _, ok := s.ByUID(uidOther); ok {
		t.Error("unknown uid resolved")
	}
	if _, ok := Static(nil).ByUID(uidLocal); ok {
		t.Error("nil Static resolved a uid")
	}
}
