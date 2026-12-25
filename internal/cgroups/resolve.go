package cgroups

import (
	"io/fs"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// rescanInterval bounds how often a Lookup miss walks the hierarchy.
	rescanInterval = time.Second
	// negativeTTL is how long an id a rescan could not resolve stays a
	// cached miss.
	negativeTTL = 30 * time.Second
	// maxNegative bounds the cached misses; the oldest goes first.
	maxNegative = 4096
)

// Workload is what a cgroup v2 directory is known to run.
type Workload struct {
	// CgroupID is the directory inode, equal to the kernfs id on 64-bit.
	CgroupID uint64
	// Path is the directory path relative to the resolver root, with a
	// leading "/" ("/" for the root itself). It is the wire cgroup_path.
	Path string
	// PodUID, ContainerID and SystemdUnit are parsed from Path (ParsePath);
	// each is empty when Path does not carry it.
	PodUID, ContainerID, SystemdUnit string
}

// Option configures a Resolver.
type Option func(*Resolver)

// WithClock replaces time.Now as the source of the rescan throttle.
func WithClock(now func() time.Time) Option {
	return func(r *Resolver) { r.now = now }
}

// WithLogger sets the logger for cgroup watcher diagnostics; nil disables
// watcher log messages.
func WithLogger(log *slog.Logger) Option {
	return func(r *Resolver) { r.log = log }
}

// Resolver maps cgroup ids to workloads by walking a cgroup v2 hierarchy,
// optionally augmented by an event-driven Linux inotify watcher (Start/Close).
// It is safe for concurrent use.
type Resolver struct {
	root string
	now  func() time.Time
	log  *slog.Logger

	mu       sync.Mutex
	byID     map[uint64]Workload
	lastScan time.Time
	scans    int
	// negative holds ids a rescan could not resolve, with the time each
	// entry expires. maxNegative bounds it; it is a field so a test can
	// lower it.
	negative    map[uint64]time.Time
	maxNegative int

	watchMu  sync.Mutex
	watching atomic.Bool
	watch    watcherState
}

// NewResolver walks root once and returns a Resolver over it. root is the
// cgroup v2 mount point, e.g. /host/sys/fs/cgroup. A root that cannot be
// walked gives a resolver that finds nothing; Lookup retries on a miss.
func NewResolver(root string, opts ...Option) *Resolver {
	r := &Resolver{
		root:        filepath.Clean(root),
		now:         time.Now,
		negative:    map[uint64]time.Time{},
		maxNegative: maxNegative,
	}
	for _, o := range opts {
		o(r)
	}
	r.scanLocked()
	return r
}

// Root returns the cleaned root the resolver walks. A cgroup's directory is
// Root() + Workload.Path.
func (r *Resolver) Root() string { return r.root }

// Lookup returns the workload whose cgroup directory has inode id. On a miss
// it walks the hierarchy again to pick up cgroups created since the last
// walk, at most once per second (counted from the end of the last walk);
// within that second a miss is final. Each walk replaces the index, so
// removed cgroups stop resolving.
//
// An id that a walk could not resolve is cached as a miss for negativeTTL and
// triggers no walk until then; it still resolves as soon as any other walk
// finds it. Sockets owned by processes outside the hierarchy (in k3d: dockerd,
// docker-proxy, other containers of the Docker VM) would otherwise cost a walk
// every second.
func (r *Resolver) Lookup(id uint64) (Workload, bool) {
	if id == 0 {
		return Workload{}, false // no directory has inode 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if w, ok := r.byID[id]; ok {
		return w, true
	}
	now := r.now()
	if expiry, ok := r.negative[id]; ok {
		if now.Before(expiry) {
			return Workload{}, false
		}
		delete(r.negative, id)
	}
	if now.Sub(r.lastScan) < rescanInterval {
		return Workload{}, false
	}
	r.scanLocked()
	if w, ok := r.byID[id]; ok {
		return w, true
	}
	r.addNegativeLocked(id, r.lastScan.Add(negativeTTL))
	return Workload{}, false
}

// addNegativeLocked caches id as a miss until expiry. At the bound it first
// drops the expired entries, then, if still full, the one expiring first
// (the oldest: every entry gets the same TTL).
func (r *Resolver) addNegativeLocked(id uint64, expiry time.Time) {
	if len(r.negative) >= r.maxNegative {
		now := r.lastScan
		var oldest uint64
		var oldestExpiry time.Time
		first := true
		for k, e := range r.negative {
			if !now.Before(e) {
				delete(r.negative, k)
				continue
			}
			if first || e.Before(oldestExpiry) {
				oldest, oldestExpiry, first = k, e, false
			}
		}
		if len(r.negative) >= r.maxNegative {
			delete(r.negative, oldest)
		}
	}
	r.negative[id] = expiry
}

// workloadFor constructs a Workload for a directory at path with inode ino.
func (r *Resolver) workloadFor(path string, ino uint64) (Workload, bool) {
	cgPath, ok := r.cgroupPath(path)
	if !ok {
		return Workload{}, false
	}
	pod, ctr, unit := ParsePath(cgPath)
	return Workload{
		CgroupID:    ino,
		Path:        cgPath,
		PodUID:      pod,
		ContainerID: ctr,
		SystemdUnit: unit,
	}, true
}

// cgroupPath turns an absolute directory path under r.root into the wire
// cgroup path ("/" for r.root itself, "/a/b" for children).
func (r *Resolver) cgroupPath(path string) (string, bool) {
	rel, err := filepath.Rel(r.root, path)
	if err != nil {
		return "", false
	}
	if rel == "." {
		return "/", true
	}
	return "/" + filepath.ToSlash(rel), true
}

// upsertWorkload indexes w and clears any negative cache entry for its id.
func (r *Resolver) upsertWorkload(w Workload) {
	r.mu.Lock()
	r.byID[w.CgroupID] = w
	delete(r.negative, w.CgroupID)
	r.mu.Unlock()
}

// removeWorkload drops id from the index if it still refers to cgPath.
func (r *Resolver) removeWorkload(id uint64, cgPath string) {
	r.mu.Lock()
	if cur, ok := r.byID[id]; ok && cur.Path == cgPath {
		delete(r.byID, id)
	}
	r.mu.Unlock()
}

// replaceIndex swaps the full workload index under r.mu and clears any
// negative cache entries resolved by idx.
func (r *Resolver) replaceIndex(idx map[uint64]Workload) {
	r.mu.Lock()
	r.scans++
	r.byID = idx
	for ino := range idx {
		delete(r.negative, ino)
	}
	r.lastScan = r.now()
	r.mu.Unlock()
}

// rescan rebuilds the index under r.mu.
func (r *Resolver) rescan() {
	r.mu.Lock()
	r.scanLocked()
	r.mu.Unlock()
}

// scanLocked rebuilds the index and stamps lastScan when the walk is done, so
// the rescan interval runs from the end of a slow walk. The caller holds r.mu
// (or owns r).
func (r *Resolver) scanLocked() {
	r.scans++

	idx := make(map[uint64]Workload, len(r.byID))
	// Errors never abort the walk: a cgroup removed between listing and
	// stat, or a directory that cannot be read, only drops that subtree.
	_ = filepath.WalkDir(r.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return fs.SkipDir
		}
		ino, ok := inode(fi)
		if !ok {
			return nil
		}
		w, ok := r.workloadFor(path, ino)
		if !ok {
			return nil
		}
		idx[ino] = w
		delete(r.negative, ino)
		return nil
	})
	r.byID = idx
	r.lastScan = r.now()
}
