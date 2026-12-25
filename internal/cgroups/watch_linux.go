//go:build linux

package cgroups

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// cgroupWatchMask observes cgroup v2 directory creation, deletion, and moves.
// IN_ONLYDIR guarantees we only watch directories; IN_ISDIR is returned in
// event masks by the kernel for directory child events.
const cgroupWatchMask = unix.IN_CREATE | unix.IN_DELETE |
	unix.IN_MOVED_TO | unix.IN_MOVED_FROM |
	unix.IN_DELETE_SELF | unix.IN_ONLYDIR

// watcherState holds the active Linux inotify watcher lifecycle handles.
type watcherState struct {
	cancel context.CancelFunc
	done   chan struct{}
	dw     *dirWatcher // exposed for in-package tests
}

// Start begins event-driven Linux inotify watching over the resolver's cgroup
// v2 hierarchy (SRS FR-3.1). Watches for all existing directories are
// registered synchronously before Start returns, so directories created
// immediately after Start are observed without a race.
//
// If inotify cannot be initialized or the root directory cannot be watched,
// Start returns an error and the Resolver continues working via its throttled
// rescan-on-miss fallback. Watch-limit errors (ENOSPC/EMFILE/ENOMEM) on
// subdirectories or queue overflows (IN_Q_OVERFLOW) degrade gracefully to the
// existing rescan fallback rather than terminating the watcher.
//
// The watcher stops when ctx is canceled or Close is called. Calling Start
// while a watcher is already running is a no-op.
func (r *Resolver) Start(ctx context.Context) error {
	r.watchMu.Lock()
	defer r.watchMu.Unlock()

	if r.watch.done != nil {
		select {
		case <-r.watch.done:
			// Previous watcher exited (e.g. ctx canceled); allow restart.
			r.watch = watcherState{}
		default:
			return nil
		}
	}

	ifd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return fmt.Errorf("inotify_init1: %w", err)
	}
	efd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		_ = unix.Close(ifd)
		return fmt.Errorf("eventfd: %w", err)
	}

	dw := newDirWatcher(r, ifd)
	if err := dw.addRootWatch(); err != nil {
		_ = unix.Close(ifd)
		_ = unix.Close(efd)
		return fmt.Errorf("watch cgroup root %s: %w", r.root, err)
	}
	dw.watchSubtree(r.root, nil, nil, true)

	wctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	relayDone := make(chan struct{})

	// Wake unix.Poll immediately when wctx is canceled or Close is called.
	go func() {
		defer close(relayDone)
		<-wctx.Done()
		var one [8]byte
		one[0] = 1
		_, _ = unix.Write(efd, one[:])
	}()

	r.watching.Store(true)
	r.watch = watcherState{cancel: cancel, done: done, dw: dw}

	go func() {
		defer func() {
			r.watching.Store(false)
			cancel()
			<-relayDone
			_ = unix.Close(ifd)
			_ = unix.Close(efd)
			close(done)
		}()
		dw.loop(wctx, ifd, efd)
	}()

	return nil
}

// Close stops the inotify watcher if running and waits for its goroutine and
// file descriptors to be released. Close is idempotent and safe to call even
// if Start was never called.
func (r *Resolver) Close() error {
	r.watchMu.Lock()
	defer r.watchMu.Unlock()

	if r.watch.done == nil {
		return nil
	}
	r.watch.cancel()
	<-r.watch.done
	r.watch = watcherState{}
	return nil
}

// Watching reports whether the Linux inotify watcher is currently active.
func (r *Resolver) Watching() bool {
	return r.watching.Load()
}

// dirWatcher owns the inotify watch maps. After Start returns it is accessed
// solely by the watcher goroutine.
type dirWatcher struct {
	r        *Resolver
	ifd      int
	wdToPath map[int32]string
	pathToWD map[string]int32
	pathToID map[string]uint64

	watchLimitHit bool
	overflows     uint64
}

func newDirWatcher(r *Resolver, ifd int) *dirWatcher {
	return &dirWatcher{
		r:        r,
		ifd:      ifd,
		wdToPath: make(map[int32]string),
		pathToWD: make(map[string]int32),
		pathToID: make(map[string]uint64),
	}
}

func (w *dirWatcher) addRootWatch() error {
	wd, err := unix.InotifyAddWatch(w.ifd, w.r.root, cgroupWatchMask)
	if err != nil {
		return err
	}
	w.recordWatch(int32(wd), w.r.root)
	return nil
}

func (w *dirWatcher) recordWatch(wd int32, path string) {
	if oldWD, ok := w.pathToWD[path]; ok && oldWD != wd {
		delete(w.wdToPath, oldWD)
	}
	if prev, ok := w.wdToPath[wd]; ok && prev != path {
		if w.pathToWD[prev] == wd {
			delete(w.pathToWD, prev)
		}
		delete(w.pathToID, prev)
	}
	w.wdToPath[wd] = path
	w.pathToWD[path] = wd
}

func (w *dirWatcher) addWatch(path string) error {
	wd, err := unix.InotifyAddWatch(w.ifd, path, cgroupWatchMask)
	if err != nil {
		if isWatchLimitErr(err) {
			if !w.watchLimitHit {
				w.watchLimitHit = true
				if w.r.log != nil {
					w.r.log.Warn("cgroup inotify watch limit reached; falling back to rescan-on-miss for unwatched subtrees",
						"path", path, "err", err)
				}
			}
		}
		return err
	}
	w.recordWatch(int32(wd), path)
	return nil
}

func isWatchLimitErr(err error) bool {
	return errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENOMEM)
}

// watchSubtree registers watches and indexes every directory under rootPath.
// Registering the watch inside the WalkDir callback happens before WalkDir
// reads the directory's entries, closing the mkdir-during-walk race.
// If seen is non-nil, every visited directory path is recorded in it.
// If rebuilt is non-nil, workloads are accumulated into rebuilt instead of
// upserting individually into w.r. If skipRootWatch is true, addWatch is
// skipped for rootPath itself (used by Start after addRootWatch).
func (w *dirWatcher) watchSubtree(rootPath string, seen map[string]struct{}, rebuilt map[uint64]Workload, skipRootWatch bool) {
	_ = filepath.WalkDir(rootPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if !(skipRootWatch && path == rootPath) {
			if werr := w.addWatch(path); werr != nil {
				if errors.Is(werr, unix.ENOENT) || errors.Is(werr, unix.ENOTDIR) {
					return fs.SkipDir
				}
				// On watch-limit or permission errors, still attempt to index the
				// directory so Lookup sees it immediately; future misses fall back
				// to throttled rescan.
			}
		}
		fi, err := d.Info()
		if err != nil {
			return fs.SkipDir
		}
		if seen != nil {
			seen[path] = struct{}{}
		}
		ino, ok := inode(fi)
		if !ok {
			return nil
		}
		wl, ok := w.r.workloadFor(path, ino)
		if !ok {
			return nil
		}
		w.pathToID[path] = ino
		if rebuilt != nil {
			rebuilt[ino] = wl
		} else {
			w.r.upsertWorkload(wl)
		}
		return nil
	})
}

// removeSubtree cleans up watches and index entries for targetPath and any
// watched descendants under it.
func (w *dirWatcher) removeSubtree(targetPath string) {
	var prefix string
	if targetPath == "/" {
		prefix = "/"
	} else {
		prefix = targetPath + string(filepath.Separator)
	}
	matched := make(map[string]struct{})
	for p := range w.pathToWD {
		if p == targetPath || strings.HasPrefix(p, prefix) {
			matched[p] = struct{}{}
		}
	}
	for p := range w.pathToID {
		if p == targetPath || strings.HasPrefix(p, prefix) {
			matched[p] = struct{}{}
		}
	}
	for p := range matched {
		if wd, ok := w.pathToWD[p]; ok {
			_, _ = unix.InotifyRmWatch(w.ifd, uint32(wd))
			delete(w.pathToWD, p)
			if w.wdToPath[wd] == p {
				delete(w.wdToPath, wd)
			}
		}
		if ino, ok := w.pathToID[p]; ok {
			delete(w.pathToID, p)
			if cgPath, ok := w.r.cgroupPath(p); ok {
				w.r.removeWorkload(ino, cgPath)
			}
		}
	}
}

// resyncAll rebuilds the full index and reconciles all watches in a single
// walk after an inotify queue overflow.
func (w *dirWatcher) resyncAll() {
	w.watchLimitHit = false
	seen := make(map[string]struct{}, len(w.pathToWD))
	rebuilt := make(map[uint64]Workload, len(w.pathToID))
	w.watchSubtree(w.r.root, seen, rebuilt, false)
	w.r.replaceIndex(rebuilt)

	for p, wd := range w.pathToWD {
		if _, ok := seen[p]; !ok {
			_, _ = unix.InotifyRmWatch(w.ifd, uint32(wd))
			delete(w.pathToWD, p)
			if w.wdToPath[wd] == p {
				delete(w.wdToPath, wd)
			}
		}
	}
	for p := range w.pathToID {
		if _, ok := seen[p]; !ok {
			delete(w.pathToID, p)
		}
	}
}

func (w *dirWatcher) loop(ctx context.Context, ifd, efd int) {
	buf := make([]byte, 32*1024)
	fds := []unix.PollFd{
		{Fd: int32(ifd), Events: unix.POLLIN},
		{Fd: int32(efd), Events: unix.POLLIN},
	}

	for {
		if ctx.Err() != nil {
			return
		}
		fds[0].Revents = 0
		fds[1].Revents = 0
		_, err := unix.Poll(fds, -1)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if w.r.log != nil {
				w.r.log.Warn("cgroup inotify poll failed; falling back to rescan-on-miss", "err", err)
			}
			return
		}
		if fds[1].Revents != 0 || ctx.Err() != nil {
			return
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		for {
			n, err := unix.Read(ifd, buf)
			if n > 0 {
				w.parseAndHandle(buf[:n])
			}
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
					break
				}
				if errors.Is(err, unix.EINTR) {
					continue
				}
				if w.r.log != nil {
					w.r.log.Warn("cgroup inotify read failed; falling back to rescan-on-miss", "err", err)
				}
				return
			}
			if n == 0 {
				break
			}
		}
	}
}

func (w *dirWatcher) parseAndHandle(buf []byte) {
	off := 0
	for off+unix.SizeofInotifyEvent <= len(buf) {
		wd := int32(binary.NativeEndian.Uint32(buf[off : off+4]))
		mask := binary.NativeEndian.Uint32(buf[off+4 : off+8])
		nameLen := int(binary.NativeEndian.Uint32(buf[off+12 : off+16]))
		off += unix.SizeofInotifyEvent
		if nameLen < 0 || off+nameLen > len(buf) {
			break
		}
		var name string
		if nameLen > 0 {
			raw := buf[off : off+nameLen]
			if i := bytes.IndexByte(raw, 0); i >= 0 {
				raw = raw[:i]
			}
			name = string(raw)
		}
		off += nameLen
		w.handleEvent(wd, mask, name)
	}
}

func (w *dirWatcher) handleEvent(wd int32, mask uint32, name string) {
	if mask&unix.IN_Q_OVERFLOW != 0 {
		w.overflows++
		if w.r.log != nil {
			w.r.log.Warn("cgroup inotify event queue overflowed; resyncing hierarchy", "overflows", w.overflows)
		}
		w.resyncAll()
		return
	}

	if mask&unix.IN_IGNORED != 0 {
		if p, ok := w.wdToPath[wd]; ok {
			delete(w.wdToPath, wd)
			if w.pathToWD[p] == wd {
				delete(w.pathToWD, p)
				if ino, ok := w.pathToID[p]; ok {
					delete(w.pathToID, p)
					if cgPath, ok := w.r.cgroupPath(p); ok {
						w.r.removeWorkload(ino, cgPath)
					}
				}
				if p == w.r.root {
					w.r.watching.Store(false)
				}
			}
		}
		return
	}

	if mask&unix.IN_DELETE_SELF != 0 {
		if p, ok := w.wdToPath[wd]; ok {
			if w.pathToWD[p] == wd {
				w.removeSubtree(p)
			} else {
				delete(w.wdToPath, wd)
			}
		}
		return
	}

	if mask&unix.IN_ISDIR == 0 || name == "" {
		return
	}

	parent, ok := w.wdToPath[wd]
	if !ok {
		return
	}
	fullPath := filepath.Join(parent, name)

	switch {
	case mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0:
		w.watchSubtree(fullPath, nil, nil, false)
	case mask&(unix.IN_DELETE|unix.IN_MOVED_FROM) != 0:
		w.removeSubtree(fullPath)
	}
}
