//go:build unix

package cgroups

import (
	"io/fs"
	"syscall"
)

// inode returns the inode number of a directory entry. On a 64-bit kernel the
// inode of a cgroup v2 directory is its kernfs id, the value the eBPF
// programs read as sk->sk_cgrp_data.cgroup->kn->id.
func inode(fi fs.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Ino), true
}
