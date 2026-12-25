package cgroups

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// inodeOf returns the directory inode, which on a 64-bit cgroup v2 mount is
// the kernfs id the kernel reports as the socket-owner cgroup id.
func inodeOf(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("no Stat_t for %s", path)
	}
	return uint64(st.Ino)
}

func mkdirs(t *testing.T, root string, rel ...string) {
	t.Helper()
	for _, r := range rel {
		if err := os.MkdirAll(filepath.Join(root, r), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// fakeClock is a settable clock so rescan throttling needs no sleeping.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

const (
	testUID = "1b2c3d4e-5f60-4a7b-8c9d-0123456789ab"
	testCtr = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func TestResolverLookupInitialWalk(t *testing.T) {
	root := t.TempDir()
	ctrRel := "kubepods/burstable/pod" + testUID + "/" + testCtr
	mkdirs(t, root, ctrRel, "system.slice/sshd.service")

	r := NewResolver(root)
	if r.Root() != root {
		t.Errorf("Root() = %q, want %q", r.Root(), root)
	}

	got, ok := r.Lookup(inodeOf(t, filepath.Join(root, ctrRel)))
	if !ok {
		t.Fatal("container cgroup not found by inode")
	}
	want := Workload{
		CgroupID:    inodeOf(t, filepath.Join(root, ctrRel)),
		Path:        "/" + ctrRel,
		PodUID:      testUID,
		ContainerID: testCtr,
	}
	if got != want {
		t.Errorf("Lookup = %+v, want %+v", got, want)
	}
	if dir := r.Root() + got.Path; dir != filepath.Join(root, ctrRel) {
		t.Errorf("Root()+Path = %q, want %q", dir, filepath.Join(root, ctrRel))
	}

	svc, ok := r.Lookup(inodeOf(t, filepath.Join(root, "system.slice/sshd.service")))
	if !ok || svc.SystemdUnit != "sshd.service" || svc.Path != "/system.slice/sshd.service" {
		t.Errorf("service lookup = %+v, %v", svc, ok)
	}

	rootW, ok := r.Lookup(inodeOf(t, root))
	if !ok || rootW.Path != "/" {
		t.Errorf("root lookup = %+v, %v; want Path \"/\"", rootW, ok)
	}

	if _, ok := r.Lookup(0); ok {
		t.Error("Lookup(0) found a workload")
	}
}

func TestResolverRescansOnMiss(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "kubepods/burstable/pod"+testUID+"/"+testCtr)

	clk := &fakeClock{now: time.Unix(1_000, 0)}
	r := NewResolver(root, WithClock(clk.Now))
	if r.scans != 1 {
		t.Fatalf("scans after NewResolver = %d, want 1", r.scans)
	}

	newRel := "kubepods/burstable/pod" + testUID + "/" + "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	mkdirs(t, root, newRel)
	id := inodeOf(t, filepath.Join(root, newRel))

	// Within one second of the last walk a miss does not rescan.
	if _, ok := r.Lookup(id); ok {
		t.Fatal("found a directory created after the last walk, within the rescan interval")
	}
	clk.Advance(999 * time.Millisecond)
	if _, ok := r.Lookup(id); ok {
		t.Fatal("rescanned before one second elapsed")
	}
	if r.scans != 1 {
		t.Fatalf("scans = %d, want 1 (rescan is at most once per second)", r.scans)
	}

	// After the interval, one miss triggers one rescan that finds it.
	clk.Advance(time.Millisecond)
	w, ok := r.Lookup(id)
	if !ok {
		t.Fatal("directory created after NewResolver not found after the rescan interval")
	}
	if w.CgroupID != id || w.Path != "/"+newRel || w.PodUID != testUID {
		t.Errorf("Lookup = %+v", w)
	}
	if r.scans != 2 {
		t.Fatalf("scans = %d, want 2", r.scans)
	}

	// A hit never rescans, and neither does a repeated miss within the interval.
	if _, ok := r.Lookup(id); !ok {
		t.Fatal("cached entry lost")
	}
	if _, ok := r.Lookup(1<<62 + 7); ok {
		t.Fatal("found a nonexistent id")
	}
	if r.scans != 2 {
		t.Fatalf("scans = %d, want 2 (hit and throttled miss must not walk)", r.scans)
	}
}

func TestResolverRescanDropsRemovedCgroups(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "a", "b")
	clk := &fakeClock{now: time.Unix(1_000, 0)}
	r := NewResolver(root, WithClock(clk.Now))

	idA, idB := inodeOf(t, filepath.Join(root, "a")), inodeOf(t, filepath.Join(root, "b"))
	if err := os.Remove(filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Lookup(idA); !ok {
		t.Fatal("cached entry for a should survive until the next rescan")
	}

	clk.Advance(time.Second)
	if _, ok := r.Lookup(1<<62 + 9); ok { // a miss forces the rescan
		t.Fatal("found a nonexistent id")
	}
	if _, ok := r.Lookup(idA); ok {
		t.Error("removed cgroup still resolves after the rescan")
	}
	if _, ok := r.Lookup(idB); !ok {
		t.Error("surviving cgroup lost by the rescan")
	}
}

func TestResolverWalkSurvivesUnreadableDir(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "a/inner", "b")
	locked := filepath.Join(root, "a")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	// A directory that cannot be listed (as one that vanished mid-walk)
	// must not abort the walk: its sibling is still indexed.
	r := NewResolver(root)
	if _, ok := r.Lookup(inodeOf(t, filepath.Join(root, "b"))); !ok {
		t.Error("walk aborted at an unreadable directory")
	}
}

func TestResolverMissingRoot(t *testing.T) {
	r := NewResolver(filepath.Join(t.TempDir(), "nope"))
	if _, ok := r.Lookup(12345); ok {
		t.Error("lookup in a missing root succeeded")
	}
}

// A miss that a rescan could not resolve is cached for negativeTTL: the
// sockets of processes outside the node's cgroup tree (dockerd, the VM) stay
// unresolvable, and must not cost a hierarchy walk every second.
func TestResolverCachesMissAfterRescan(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "a")
	clk := &fakeClock{now: time.Unix(1_000, 0)}
	r := NewResolver(root, WithClock(clk.Now))
	const x, y = 1<<62 + 1, 1<<62 + 2

	clk.Advance(time.Second)
	if _, ok := r.Lookup(x); ok {
		t.Fatal("found a nonexistent id")
	}
	if r.scans != 2 {
		t.Fatalf("scans = %d, want 2 (the first miss after the interval rescans)", r.scans)
	}
	// x is now a cached negative: later misses do not rescan, even after
	// the rescan interval.
	for range 29 {
		clk.Advance(time.Second)
		if _, ok := r.Lookup(x); ok {
			t.Fatal("found a nonexistent id")
		}
	}
	if r.scans != 2 {
		t.Fatalf("scans = %d after 29 s of misses on a cached negative, want 2", r.scans)
	}
	// Another id still rescans, at most once per second overall.
	if _, ok := r.Lookup(y); ok {
		t.Fatal("found a nonexistent id")
	}
	if _, ok := r.Lookup(y + 1); ok {
		t.Fatal("found a nonexistent id")
	}
	if r.scans != 3 {
		t.Fatalf("scans = %d, want 3 (one rescan for y, none for y+1 in the same second)", r.scans)
	}
	// 30 s after it was cached, x's negative has expired.
	clk.Advance(time.Second)
	if _, ok := r.Lookup(x); ok {
		t.Fatal("found a nonexistent id")
	}
	if r.scans != 4 {
		t.Fatalf("scans = %d, want 4 (the negative for x expires after 30 s)", r.scans)
	}
	// A hit is never blocked by the cache: a known id resolves.
	if _, ok := r.Lookup(inodeOf(t, filepath.Join(root, "a"))); !ok {
		t.Error("known cgroup not found")
	}
}

// The negative cache is bounded; at the bound the oldest entry goes first.
func TestResolverNegativeCacheIsBounded(t *testing.T) {
	root := t.TempDir()
	clk := &fakeClock{now: time.Unix(1_000, 0)}
	r := NewResolver(root, WithClock(clk.Now))
	r.maxNegative = 2

	ids := []uint64{1<<62 + 1, 1<<62 + 2, 1<<62 + 3}
	for _, id := range ids {
		clk.Advance(time.Second)
		r.Lookup(id)
	}
	if n := len(r.negative); n != 2 {
		t.Fatalf("negative entries = %d, want the bound 2", n)
	}
	if _, ok := r.negative[ids[0]]; ok {
		t.Error("the oldest negative was kept at the bound")
	}
	scans := r.scans
	clk.Advance(time.Second)
	r.Lookup(ids[2]) // still cached
	if r.scans != scans {
		t.Errorf("a cached negative rescanned")
	}
	r.Lookup(ids[0]) // evicted, so it rescans
	if r.scans != scans+1 {
		t.Errorf("scans = %d, want %d (the evicted negative rescans)", r.scans, scans+1)
	}
}
