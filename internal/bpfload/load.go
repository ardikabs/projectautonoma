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

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/ardikabs/projectautonoma/internal/abi"
)

// ErrMissingCaps is wrapped into load and attach errors caused by EPERM.
var ErrMissingCaps = errors.New("CAP_BPF and CAP_PERFMON required")

// configVar is the .rodata global that carries abi.ReceptorConfig.
const configVar = "RECEPTOR_CONFIG"

// attachTracing is link.AttachTracing; tests replace it to inject failures.
var attachTracing = link.AttachTracing

// Objects is a loaded collection and the links attaching its programs.
type Objects struct {
	Collection *ebpf.Collection
	Links      []link.Link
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
	if err := abi.CheckMapSizes(spec); err != nil {
		return nil, fmt.Errorf("check maps: %w", err)
	}
	if err := abi.CheckWhitelist(spec); err != nil {
		return nil, fmt.Errorf("check programs: %w", err)
	}
	return spec, nil
}

// Instantiate writes cfg into RECEPTOR_CONFIG, loads the collection and
// attaches every program. spec is not modified. On any error everything
// created so far is closed and the error names the failing program.
func Instantiate(spec *ebpf.CollectionSpec, cfg abi.ReceptorConfig) (*Objects, error) {
	spec = spec.Copy()
	if err := injectConfig(spec, cfg); err != nil {
		return nil, err
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, wrapPermError(fmt.Errorf("load collection: %w", err))
	}

	objs := &Objects{Collection: coll}
	for _, name := range slices.Sorted(maps.Keys(coll.Programs)) {
		l, err := attachTracing(link.TracingOptions{
			Program:    coll.Programs[name],
			AttachType: spec.Programs[name].AttachType,
		})
		if err != nil {
			objs.Close()
			return nil, wrapPermError(fmt.Errorf("attach program %s: %w", name, err))
		}
		objs.Links = append(objs.Links, l)
	}
	return objs, nil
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

// wrapPermError marks EPERM failures as missing capabilities, so the caller
// sees what to grant rather than a bare "operation not permitted".
func wrapPermError(err error) error {
	if errors.Is(err, unix.EPERM) {
		return fmt.Errorf("%w: %w", ErrMissingCaps, err)
	}
	return err
}
