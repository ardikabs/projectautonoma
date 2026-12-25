//go:build !linux

package cgroups

import "context"

// watcherState is empty on non-Linux hosts where Linux inotify is unavailable.
type watcherState struct{}

// Start is a no-op on non-Linux platforms; Resolver relies on its throttled
// rescan-on-miss fallback.
func (r *Resolver) Start(context.Context) error { return nil }

// Close is a no-op on non-Linux platforms.
func (r *Resolver) Close() error { return nil }

// Watching always reports false on non-Linux platforms.
func (r *Resolver) Watching() bool { return false }
