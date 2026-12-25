//go:build privileged

package bpfload

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"

	"github.com/ardikabs/projectautonoma/internal/abi"
	"github.com/ardikabs/projectautonoma/internal/bpfobj"
	"github.com/ardikabs/projectautonoma/internal/kernlayout"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to load BPF programs")
	}
}

func parse(t *testing.T, obj []byte) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := ParseSpec(obj)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// gatePrograms returns the names of every loaded kernel program whose name
// starts with gate_.
func gatePrograms(t *testing.T) []string {
	t.Helper()
	var names []string
	for id := ebpf.ProgramID(0); ; {
		next, err := ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			return names
		}
		if err != nil {
			t.Fatalf("ProgramGetNextID(%d): %v", id, err)
		}
		id = next
		prog, err := ebpf.NewProgramFromID(id)
		if errors.Is(err, os.ErrNotExist) {
			continue // freed between the two calls
		}
		if err != nil {
			t.Fatalf("NewProgramFromID(%d): %v", id, err)
		}
		info, err := prog.Info()
		prog.Close()
		if err != nil {
			t.Fatalf("program %d info: %v", id, err)
		}
		if strings.HasPrefix(info.Name, "gate_") {
			names = append(names, info.Name)
		}
	}
}

// requireNoGatePrograms fails unless no gate_ program is loaded. The kernel
// frees a tracing program's trampoline asynchronously (about 1 s on 6.8), so
// the program outlives the close of its last fd; poll for it to go.
func requireNoGatePrograms(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		left := gatePrograms(t)
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("gate programs still loaded: %v", left)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestInstantiateAndCloseLeavesNoPrograms(t *testing.T) {
	requireRoot(t)
	requireNoGatePrograms(t)
	spec := parse(t, bpfobj.Gate())

	// A partial layout: every field the gate programs read but sk_family is
	// absent, so their reads fail with ENOENT and the verifier prunes them;
	// the programs still load and attach. A non-zero layout shows that the
	// injected bytes reach the loaded .rodata. internal/gate loads the real
	// resolved layout.
	var cfg abi.ReceptorConfig
	cfg.Layout.SkFamily = abi.FieldLoc{Offset: 16, Size: 2, Present: 1}
	objs, err := Instantiate(spec, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var loaded abi.ReceptorConfig
	if err := objs.Collection.Variables[configVar].Get(&loaded); err != nil {
		t.Errorf("read loaded %s: %v", configVar, err)
	} else if loaded != cfg {
		t.Errorf("loaded %s = %+v, want %+v", configVar, loaded, cfg)
	}
	if got, want := len(objs.Links), len(spec.Programs); got != want {
		t.Errorf("%d links, want one per program (%d)", got, want)
	}
	for _, name := range []string{"gate_set_state", "gate_tcp_sendmsg", "gate_udp_sendmsg"} {
		if objs.Collection.Programs[name] == nil {
			t.Errorf("program %s not loaded", name)
		}
	}
	if left := gatePrograms(t); len(left) != len(spec.Programs) {
		t.Errorf("kernel lists gate programs %v while loaded, want %d", left, len(spec.Programs))
	}

	if err := objs.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireNoGatePrograms(t)
}

func TestInstantiateLoadsMapsOnlyObject(t *testing.T) {
	requireRoot(t)
	spec := parse(t, bpfobj.Receptord())

	objs, err := Instantiate(spec, abi.ReceptorConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()

	for _, name := range []string{
		"FLOW_STATS_0", "FLOW_STATS_1", "FLOW_EPOCH", "SOCK_CTX", "PRECURSOR_EVENTS",
		"PRECURSOR_RATELIMIT", "DROP_REASON_FILTER", "RECEPTOR_TELEMETRY",
	} {
		if objs.Collection.Maps[name] == nil {
			t.Errorf("map %s not created; have %v", name, slices.Sorted(maps.Keys(objs.Collection.Maps)))
		}
	}
	if objs.SkbDropReasonActive {
		t.Error("SkbDropReasonActive = true when DropReasons was empty")
	}
	if objs.Collection.Programs[SkbDropProgram] != nil {
		t.Errorf("program %s loaded when DropReasons was empty", SkbDropProgram)
	}
}

func TestInstantiatePopulatesDropReasonFilter(t *testing.T) {
	requireRoot(t)
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Fatal(err)
	}
	if !kernlayout.ProbeKfreeSkbReason(kspec) {
		t.Skip("kernel kfree_skb tracepoint lacks reason argument (< 5.17)")
	}
	spec := parse(t, bpfobj.Receptord())

	codes := []uint32{3, 5, 16}
	objs, err := InstantiateWith(spec, abi.ReceptorConfig{}, Options{
		OptionalPrefixes: []string{"udp_", "tcp_v4_", "tcp_v6_", "tcp_sendmsg", "tcp_conn_"},
		DropReasons:      codes,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()

	if !objs.SkbDropReasonActive {
		t.Error("SkbDropReasonActive = false, want true")
	}
	if objs.Collection.Programs[SkbDropProgram] == nil {
		t.Fatalf("program %s not loaded", SkbDropProgram)
	}
	m := objs.Collection.Maps[dropReasonFilterMap]
	for _, code := range codes {
		var val uint8
		if err := m.Lookup(code, &val); err != nil || val != 1 {
			t.Errorf("DROP_REASON_FILTER[%d] = (%d, %v), want (1, nil)", code, val, err)
		}
	}
	var benign uint8
	if err := m.Lookup(uint32(1), &benign); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("DROP_REASON_FILTER[1] lookup err = %v, want ErrKeyNotExist", err)
	}
}

func TestInstantiateRollsBackOnBadAttachTarget(t *testing.T) {
	requireRoot(t)
	requireNoGatePrograms(t)
	spec := parse(t, bpfobj.Gate())
	bad := "gate_tcp_sendmsg"
	spec.Programs[bad].AttachTo = "receptord_no_such_fn"

	objs, err := Instantiate(spec, abi.ReceptorConfig{})
	if err == nil {
		objs.Close()
		t.Fatal("Instantiate succeeded with a bogus attach target")
	}
	if !strings.Contains(err.Error(), bad) {
		t.Errorf("error %q does not name program %s", err, bad)
	}
	requireNoGatePrograms(t)
}

// A failure after some programs are already attached must close those links
// and the collection.
func TestInstantiateRollsBackOnAttachFailure(t *testing.T) {
	requireRoot(t)
	requireNoGatePrograms(t)
	spec := parse(t, bpfobj.Gate())
	names := slices.Sorted(maps.Keys(spec.Programs))
	last := names[len(names)-1]

	var attached int
	orig := attachFunc
	attachFunc = func(name string, opts link.TracingOptions) (link.Link, error) {
		if attached == len(names)-1 {
			return nil, errors.New("injected attach failure")
		}
		attached++
		return orig(name, opts)
	}
	t.Cleanup(func() { attachFunc = orig })

	objs, err := Instantiate(spec, abi.ReceptorConfig{})
	if err == nil {
		objs.Close()
		t.Fatal("Instantiate succeeded despite the injected failure")
	}
	if attached != len(names)-1 {
		t.Fatalf("attached %d programs before failing, want %d", attached, len(names)-1)
	}
	if !strings.Contains(err.Error(), last) {
		t.Errorf("error %q does not name program %s", err, last)
	}
	requireNoGatePrograms(t)
}

// failAttach makes attachFunc fail for the named program with err and attach
// every other program for real.
func failAttach(t *testing.T, name string, err error) {
	t.Helper()
	orig := attachFunc
	attachFunc = func(n string, opts link.TracingOptions) (link.Link, error) {
		if n == name {
			return nil, err
		}
		return orig(n, opts)
	}
	t.Cleanup(func() { attachFunc = orig })
}

// An optional program whose attach is unsupported is dropped and reported; the
// rest stay attached.
func TestInstantiateSkipsUnsupportedOptional(t *testing.T) {
	requireRoot(t)
	requireNoGatePrograms(t)
	spec := parse(t, bpfobj.Gate())
	const skipped = "gate_udp_sendmsg"
	failAttach(t, skipped, fmt.Errorf("create raw tracepoint: %w", ebpf.ErrNotSupported))

	objs, err := InstantiateWith(spec, abi.ReceptorConfig{}, Options{OptionalPrefixes: []string{"gate_udp_"}})
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()

	if want := []string{skipped}; !slices.Equal(objs.Skipped, want) {
		t.Errorf("Skipped = %v, want %v", objs.Skipped, want)
	}
	if got, want := len(objs.Links), len(spec.Programs)-1; got != want {
		t.Errorf("%d links, want %d (every program but %s)", got, want, skipped)
	}
	if objs.Collection.Programs[skipped] != nil {
		t.Errorf("skipped program %s is still in the collection", skipped)
	}
	for _, name := range []string{"gate_set_state", "gate_tcp_sendmsg"} {
		if objs.Collection.Programs[name] == nil {
			t.Errorf("program %s missing from the collection", name)
		}
	}
	if left := gatePrograms(t); len(left) != len(spec.Programs)-1 {
		t.Errorf("kernel lists gate programs %v while loaded, want %d", left, len(spec.Programs)-1)
	}

	if err := objs.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	requireNoGatePrograms(t)
}

// The same failure without the optional prefix is fatal and rolls back.
func TestInstantiateUnsupportedRequiredRollsBack(t *testing.T) {
	requireRoot(t)
	requireNoGatePrograms(t)
	spec := parse(t, bpfobj.Gate())
	const name = "gate_udp_sendmsg"
	failAttach(t, name, fmt.Errorf("create raw tracepoint: %w", ebpf.ErrNotSupported))

	objs, err := InstantiateWith(spec, abi.ReceptorConfig{}, Options{OptionalPrefixes: []string{"gate_other_"}})
	if err == nil {
		objs.Close()
		t.Fatal("InstantiateWith succeeded though a required program failed to attach")
	}
	if !strings.Contains(err.Error(), name) {
		t.Errorf("error %q does not name program %s", err, name)
	}
	if !strings.Contains(err.Error(), "requires Linux >= 5.15 on x86_64 or >= 6.4 on arm64") {
		t.Errorf("error %q does not mention the kernel version floor", err)
	}
	if !errors.Is(err, ebpf.ErrNotSupported) {
		t.Errorf("error %q lost its cause", err)
	}
	requireNoGatePrograms(t)
}

// Only unsupported failures are forgiven: any other failure of an optional
// program still rolls everything back.
func TestInstantiateOptionalOtherFailureRollsBack(t *testing.T) {
	requireRoot(t)
	requireNoGatePrograms(t)
	spec := parse(t, bpfobj.Gate())
	const name = "gate_udp_sendmsg"
	failAttach(t, name, errors.New("injected attach failure"))

	objs, err := InstantiateWith(spec, abi.ReceptorConfig{}, Options{OptionalPrefixes: []string{"gate_udp_"}})
	if err == nil {
		objs.Close()
		t.Fatal("InstantiateWith skipped an optional program over a failure that is not unsupported")
	}
	if !strings.Contains(err.Error(), name) {
		t.Errorf("error %q does not name program %s", err, name)
	}
	requireNoGatePrograms(t)
}
