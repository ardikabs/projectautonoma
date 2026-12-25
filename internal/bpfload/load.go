// Package bpfload parses, validates, loads and attaches the receptord BPF
// object. Links are file-descriptor backed and nothing is pinned, so closing
// the Objects (or the process exiting) detaches everything (NFR-3).
package bpfload

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

// ErrMissingCaps is wrapped into load and attach errors caused by EPERM.
var ErrMissingCaps = errors.New("CAP_BPF and CAP_PERFMON required")

// configVar is the .rodata global that carries abi.ReceptorConfig.
const configVar = "RECEPTOR_CONFIG"

// SkbDropProgram is the ELF name of the kfree_skb drop sensor (FR-2.3).
const SkbDropProgram = "skb_drop"

// dropReasonFilterMap is the hash map of actionable skb_drop_reason codes.
const dropReasonFilterMap = "DROP_REASON_FILTER"

// enotsupp is the kernel-internal ENOTSUPP (524). Unlike EOPNOTSUPP it is not
// in the userspace headers, and x/sys/unix does not define it, yet BPF attach
// paths return it, for example fentry on an architecture without trampolines.
const enotsupp = syscall.Errno(524)

// attachFunc attaches the program the collection calls name; tests replace it
// to inject failures. By default it is link.AttachTracing.
var attachFunc = func(_ string, opts link.TracingOptions) (link.Link, error) {
	return link.AttachTracing(opts)
}

// Options tunes InstantiateWith.
type Options struct {
	// OptionalPrefixes lists name prefixes of optional programs. An optional
	// program whose attach fails because the kernel does not support it is
	// dropped and recorded in Objects.Skipped instead of failing the load.
	// Empty prefixes are ignored.
	OptionalPrefixes []string

	// DropReasons is the set of actionable skb_drop_reason codes (from
	// kernlayout.ResolveDropReasons / DropReasonCodes) to populate into
	// DROP_REASON_FILTER before attaching skb_drop (FR-2.3).
	//
	// When empty, skb_drop is omitted from the spec before loading so kernels
	// whose kfree_skb tracepoint lacks a reason argument (< 5.17) never load
	// or verify it, and Objects.SkbDropReasonActive is false.
	DropReasons []uint32
}

// optional reports whether the program called name is optional.
func (o Options) optional(name string) bool {
	for _, prefix := range o.OptionalPrefixes {
		if prefix != "" && strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// Objects is a loaded collection and the links attaching its programs.
type Objects struct {
	Collection *ebpf.Collection
	Links      []link.Link
	// Skipped is the sorted names of the optional programs that were dropped
	// because the kernel does not support attaching them. They are closed and
	// no longer in Collection.Programs.
	Skipped []string
	// SkbDropReasonActive reports whether skb_drop is loaded and attached with
	// DROP_REASON_FILTER populated (SRS FEATURE_SKB_DROP_REASON).
	SkbDropReasonActive bool
}

// Close detaches every program, then releases the programs and maps.
func (o *Objects) Close() error {
	var errs []error
	for i := len(o.Links) - 1; i >= 0; i-- {
		if err := o.Links[i].Close(); err != nil {
			errs = append(errs, fmt.Errorf("close link %d: %w", i, err))
		}
	}
	o.Links = nil
	if o.Collection != nil {
		o.Collection.Close()
		o.Collection = nil
	}
	return errors.Join(errs...)
}

// ParseSpec parses a BPF ELF object and validates it against the map
// inventory and the program whitelist. Nothing is loaded into the kernel.
func ParseSpec(obj []byte) (*ebpf.CollectionSpec, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	if err != nil {
		return nil, fmt.Errorf("parse BPF object: %w", err)
	}
	if err := validate(spec); err != nil {
		return nil, err
	}
	return spec, nil
}

// validate checks spec against the map inventory and the program whitelist.
func validate(spec *ebpf.CollectionSpec) error {
	if err := abi.CheckMapSizes(spec); err != nil {
		return fmt.Errorf("check maps: %w", err)
	}
	if err := abi.CheckWhitelist(spec); err != nil {
		return fmt.Errorf("check programs: %w", err)
	}
	return nil
}

// Instantiate is InstantiateWith with no optional programs.
func Instantiate(spec *ebpf.CollectionSpec, cfg abi.ReceptorConfig) (*Objects, error) {
	return InstantiateWith(spec, cfg, Options{})
}

// InstantiateWith writes cfg into RECEPTOR_CONFIG, loads the collection and
// attaches every program. spec is not modified. It first re-runs the checks of
// ParseSpec on spec, before any kernel call, so a spec edited after parsing
// cannot bypass them.
//
// A program that opts marks optional and whose attach fails as unsupported is
// closed and listed in Objects.Skipped. Any other failure, and any failure of
// a required program, closes everything created so far and returns an error
// naming the failing program.
func InstantiateWith(spec *ebpf.CollectionSpec, cfg abi.ReceptorConfig, opts Options) (*Objects, error) {
	if err := validate(spec); err != nil {
		return nil, err
	}
	spec = spec.Copy()
	if len(opts.DropReasons) == 0 {
		delete(spec.Programs, SkbDropProgram)
	}
	if err := injectConfig(spec, cfg); err != nil {
		return nil, err
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, wrapPermError(fmt.Errorf("load collection: %w", err))
	}

	if len(opts.DropReasons) > 0 {
		if err := populateDropReasons(coll, opts.DropReasons); err != nil {
			coll.Close()
			return nil, err
		}
	}

	objs := &Objects{Collection: coll}
	for _, name := range slices.Sorted(maps.Keys(coll.Programs)) {
		l, err := attachFunc(name, link.TracingOptions{
			Program:    coll.Programs[name],
			AttachType: spec.Programs[name].AttachType,
		})
		if err != nil {
			if opts.optional(name) && isUnsupported(err) {
				coll.DetachProgram(name).Close()
				objs.Skipped = append(objs.Skipped, name)
				continue
			}
			objs.Close()
			if isUnsupported(err) {
				return nil, wrapPermError(fmt.Errorf("attach program %s (requires Linux >= 5.15 on x86_64 or >= 6.4 on arm64): %w", name, err))
			}
			return nil, wrapPermError(fmt.Errorf("attach program %s: %w", name, err))
		}
		objs.Links = append(objs.Links, l)
		if name == SkbDropProgram {
			objs.SkbDropReasonActive = true
		}
	}
	return objs, nil
}

// populateDropReasons writes every actionable skb_drop_reason code into
// DROP_REASON_FILTER before skb_drop is attached.
func populateDropReasons(coll *ebpf.Collection, codes []uint32) error {
	m := coll.Maps[dropReasonFilterMap]
	if m == nil {
		return fmt.Errorf("map %s: missing from loaded collection", dropReasonFilterMap)
	}
	const allow uint8 = 1
	for _, code := range codes {
		if err := m.Put(code, allow); err != nil {
			return fmt.Errorf("populate %s[%d]: %w", dropReasonFilterMap, code, err)
		}
	}
	return nil
}

// injectConfig writes cfg into the RECEPTOR_CONFIG .rodata variable. The
// variable is frozen at load, so the verifier sees cfg as constants.
func injectConfig(spec *ebpf.CollectionSpec, cfg abi.ReceptorConfig) error {
	v, ok := spec.Variables[configVar]
	if !ok {
		return fmt.Errorf("BPF object has no %s variable", configVar)
	}
	if err := v.Set(cfg); err != nil {
		return fmt.Errorf("set %s: %w", configVar, err)
	}
	return nil
}

// isUnsupported reports whether err says the kernel cannot attach a program of
// this kind, as opposed to the attach being refused or misconfigured.
func isUnsupported(err error) bool {
	return errors.Is(err, ebpf.ErrNotSupported) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, enotsupp)
}

// wrapPermError marks EPERM failures as missing capabilities, so the caller
// sees what to grant rather than a bare "operation not permitted".
func wrapPermError(err error) error {
	if errors.Is(err, unix.EPERM) {
		return fmt.Errorf("%w: %w", ErrMissingCaps, err)
	}
	return err
}
