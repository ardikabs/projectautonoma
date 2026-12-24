// Package bpfobj embeds the compiled BPF objects so Go builds and tests need
// no Rust toolchain. The objects are build outputs of `make ebpf` and are
// committed.
package bpfobj

import _ "embed"

//go:embed receptord.bpf.o
var receptord []byte

//go:embed receptord-gate.bpf.o
var gate []byte

// Receptord returns the production BPF object (built without the gate feature).
func Receptord() []byte { return receptord }

// Gate returns the Phase-0 gate BPF object (built with --features gate).
func Gate() []byte { return gate }
