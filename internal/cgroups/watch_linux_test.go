//go:build linux

package cgroups

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// waitUntil polls cond until it returns true or the deadline passes.
func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func TestResolverInotifyCreateNestedAndDelete(t *testing.T) {
	root := t.TempDir()
	clk := &fakeClock{now: time.Unix(1_000, 0)}
	r := NewResolver(root, WithClock(clk.Now))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	if !r.Watching() {
		t.Fatal("Watching() = false after Start")
	}
	// Starting twice is a safe no-op.
	if err := r.Start(ctx); err != nil {
		t.Fatalf("second Start: %v", err)
	}

	// Create a nested Kubernetes pod/container cgroup tree after Start without
	// advancing fakeClock, so rescan-on-miss CANNOT trigger.
	ctrRel := "kubepods/burstable/pod" + testUID + "/" + testCtr
	mkdirs(t, root, ctrRel)
	ctrPath := filepath.Join(root, ctrRel)
	ctrID := inodeOf(t, ctrPath)

	waitUntil(t, 2*time.Second, "newly created nested cgroup to resolve", func() bool {
		w, ok := r.Lookup(ctrID)
		return ok && w.Path == "/"+ctrRel && w.PodUID == testUID && w.ContainerID == testCtr
	})

	// Prove no full rescan occurred: r.scans stayed at 1.
	r.mu.Lock()
	scans := r.scans
	r.mu.Unlock()
	if scans != 1 {
		t.Errorf("scans = %d, want 1 (inotify should index without rescanning)", scans)
	}

	// Create a sibling under the dynamically watched pod directory.
	sibRel := "kubepods/burstable/pod" + testUID + "/fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	mkdirs(t, root, sibRel)
	sibID := inodeOf(t, filepath.Join(root, sibRel))
	waitUntil(t, 2*time.Second, "sibling under dynamically watched parent to resolve", func() bool {
		w, ok := r.Lookup(sibID)
		return ok && w.Path == "/"+sibRel
	})

	// Remove the entire pod directory tree; both containers must stop resolving
	// immediately without any rescan.
	podPath := filepath.Join(root, "kubepods/burstable/pod"+testUID)
	if err := os.RemoveAll(podPath); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 2*time.Second, "removed cgroups to disappear from index", func() bool {
		_, ok1 := r.Lookup(ctrID)
		_, ok2 := r.Lookup(sibID)
		return !ok1 && !ok2
	})
}

func TestResolverInotifyMoveInAndOut(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	clk := &fakeClock{now: time.Unix(2_000, 0)}
	r := NewResolver(root, WithClock(clk.Now))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := r.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	// Create a directory tree outside root, then move it in (IN_MOVED_TO).
	src := filepath.Join(outside, "system.slice")
	if err := os.MkdirAll(filepath.Join(src, "nginx.service"), 0o755); err != nil {
		t.Fatal(err)
	}
	svcID := inodeOf(t, filepath.Join(src, "nginx.service"))

	// Seed a negative cache entry for svcID to verify IN_MOVED_TO clears it.
	r.mu.Lock()
	r.negative[svcID] = clk.Now().Add(negativeTTL)
	r.mu.Unlock()

	dst := filepath.Join(root, "system.slice")
	if err := os.Rename(src, dst); err != nil {
		t.Fatal(err)
	}

	waitUntil(t, 2*time.Second, "moved-in subtree to resolve and clear negative cache", func() bool {
		w, ok := r.Lookup(svcID)
		return ok && w.SystemdUnit == "nginx.service" && w.Path == "/system.slice/nginx.service"
	})

	r.mu.Lock()
	_, negStillPresent := r.negative[svcID]
	r.mu.Unlock()
	if negStillPresent {
		t.Error("negative cache entry was not cleared when inotify indexed the inode")
	}

	// Move it back out (IN_MOVED_FROM); it must stop resolving immediately.
	if err := os.Rename(dst, src); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 2*time.Second, "moved-out subtree to be evicted", func() bool {
		_, ok := r.Lookup(svcID)
		return !ok
	})
}

func TestResolverInotifyOverflowResync(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "a")
	r := NewResolver(root)

	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatalf("InotifyInit1: %v", err)
	}
	defer unix.Close(ifd)

	dw := newDirWatcher(r, ifd)
	if err := dw.addRootWatch(); err != nil {
		t.Fatalf("addRootWatch: %v", err)
	}
	dw.watchSubtree(root, nil, nil, true)

	idA := inodeOf(t, filepath.Join(root, "a"))
	// Mutate filesystem without delivering individual events (simulating dropped events).
	// Create the new subtree before removing "a" so the filesystem cannot reuse
	// idA for one of the newly created directories.
	mkdirs(t, root, "system.slice/after-overflow.service")
	idNew := inodeOf(t, filepath.Join(root, "system.slice/after-overflow.service"))
	if err := os.Remove(filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}

	// Deliver IN_Q_OVERFLOW.
	dw.handleEvent(-1, unix.IN_Q_OVERFLOW, "")

	if dw.overflows != 1 {
		t.Fatalf("overflows = %d, want 1", dw.overflows)
	}
	if w, ok := r.Lookup(idA); ok {
		t.Errorf("removed directory still present after overflow resync: %+v", w)
	}
	if _, watched := dw.pathToWD[filepath.Join(root, "a")]; watched {
		t.Error("watch for removed directory was not pruned after overflow resync")
	}
	w, ok := r.Lookup(idNew)
	if !ok || w.SystemdUnit != "after-overflow.service" {
		t.Errorf("new directory after overflow = %+v, %v", w, ok)
	}
	if _, watched := dw.pathToWD[filepath.Join(root, "system.slice/after-overflow.service")]; !watched {
		t.Error("new directory was not watched after overflow resync")
	}
}

func TestResolverInotifyCloseAndCancelLifecycle(t *testing.T) {
	root := t.TempDir()
	r := NewResolver(root)

	// Close before Start is a safe no-op.
	if err := r.Close(); err != nil {
		t.Fatalf("Close before Start: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	if err := r.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	cancel()
	waitUntil(t, 2*time.Second, "watcher to stop on ctx cancel", func() bool {
		return !r.Watching()
	})
	if err := r.Close(); err != nil {
		t.Fatalf("Close after cancel: %v", err)
	}
	// Second Close is idempotent.
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	// Missing root returns an error from Start and does not mark Watching.
	missing := NewResolver(filepath.Join(t.TempDir(), "does-not-exist"))
	if err := missing.Start(context.Background()); err == nil {
		t.Error("Start on missing root succeeded, want error")
		_ = missing.Close()
	}
	if missing.Watching() {
		t.Error("Watching() = true after failed Start")
	}
}

func TestResolverInotifyDeleteAndRecreateSamePath(t *testing.T) {
	root := t.TempDir()
	rel := "system.slice/recreated.service"
	mkdirs(t, root, rel)
	dirPath := filepath.Join(root, rel)

	clk := &fakeClock{now: time.Unix(3_000, 0)}
	r := NewResolver(root, WithClock(clk.Now))

	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatalf("InotifyInit1: %v", err)
	}
	defer unix.Close(ifd)

	dw := newDirWatcher(r, ifd)
	if err := dw.addRootWatch(); err != nil {
		t.Fatalf("addRootWatch: %v", err)
	}
	dw.watchSubtree(root, nil, nil, true)

	oldWD, ok := dw.pathToWD[dirPath]
	if !ok {
		t.Fatalf("expected watch on %s", dirPath)
	}
	oldID := inodeOf(t, dirPath)

	// Delete and recreate the same directory path, creating a holder first so
	// the recreated directory gets a distinct inode.
	if err := os.Remove(dirPath); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, root, "system.slice/holder.service")
	mkdirs(t, root, rel)
	newID := inodeOf(t, dirPath)
	if newID == oldID {
		t.Logf("note: filesystem reused inode %d; verifying watch-descriptor protection", newID)
	}

	// Simulate IN_CREATE arriving for the recreated directory before delayed
	// IN_DELETE_SELF / IN_IGNORED arrive for oldWD.
	dw.watchSubtree(dirPath, nil, nil, false)
	newWD := dw.pathToWD[dirPath]
	if newWD == oldWD {
		t.Fatalf("expected distinct watch descriptor after recreate (old=%d, new=%d)", oldWD, newWD)
	}
	if _, stillMapped := dw.wdToPath[oldWD]; stillMapped {
		t.Errorf("recordWatch left stale wdToPath[%d] mapped after path %s moved to wd %d", oldWD, dirPath, newWD)
	}

	// Deliver delayed IN_DELETE_SELF and IN_IGNORED for oldWD; also verify
	// defense-in-depth when a stale wdToPath entry exists while pathToWD points
	// to newWD.
	dw.wdToPath[oldWD] = dirPath
	dw.handleEvent(oldWD, unix.IN_DELETE_SELF, "")
	if w, ok := r.Lookup(newID); !ok || w.Path != "/"+rel {
		t.Fatalf("delayed IN_DELETE_SELF evicted live cgroup: %+v, %v", w, ok)
	}
	if dw.pathToWD[dirPath] != newWD {
		t.Fatalf("delayed IN_DELETE_SELF removed live watch: got %d, want %d", dw.pathToWD[dirPath], newWD)
	}

	dw.wdToPath[oldWD] = dirPath
	dw.handleEvent(oldWD, unix.IN_IGNORED, "")
	if w, ok := r.Lookup(newID); !ok || w.Path != "/"+rel {
		t.Fatalf("delayed IN_IGNORED evicted live cgroup: %+v, %v", w, ok)
	}
	if dw.pathToWD[dirPath] != newWD || dw.pathToID[dirPath] != newID {
		t.Fatalf("delayed IN_IGNORED corrupted live state: pathToWD=%d pathToID=%d", dw.pathToWD[dirPath], dw.pathToID[dirPath])
	}

	// Verify IN_IGNORED on the root watch clears r.Watching().
	r.watching.Store(true)
	rootWD := dw.pathToWD[root]
	dw.handleEvent(rootWD, unix.IN_IGNORED, "")
	if r.Watching() {
		t.Error("Watching() = true after root IN_IGNORED, want false")
	}
}
